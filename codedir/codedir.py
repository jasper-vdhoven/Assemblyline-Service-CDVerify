import datetime
import json
import re
from base64 import b64decode

import machofile
import requests
from assemblyline_v4_service.common.base import ServiceBase
from assemblyline_v4_service.common.request import ServiceRequest
from assemblyline_v4_service.common.result import (
    BODY_FORMAT,
    Heuristic,
    Result,
    ResultSection,
)

from codedir.c_defs import cparser
from codedir.cd import parse_cd_data


class CodeDirectory(ServiceBase):
    def __init__(self, config: dict | None):
        super().__init__(config)
        self.request: ServiceRequest | None = None
        self.pattern = re.compile(r"CDHash:\t\s*([0-9a-fA-F]{64}).*")
        self.session = requests.Session()
        self.ticket_data = None
        self.is_revoked = False
        self.cd_hash = None

    def _query_cdhash(self, cdhash: str):
        url = "https://api.apple-cloudkit.com/database/1/com.apple.gk.ticket-delivery/production/public/records/lookup"

        headers = {"Content-Type": "application/json"}
        record_name = f"2/2/{cdhash[:40].lower()}"
        payload = {"records": [{"recordName": record_name}]}

        self.log.info(f"Querying CDHash '{cdhash}' against Apple's Notary API")

        r = self.session.post(url, json=payload, headers=headers)
        if r.status_code == 200:
            self.log.info("200 OK for CDHash")
            return r.json()
        else:
            self.log.error(f"Could not query CDHash '{cdhash}' | {r.status_code}")
            return None

    def _process_ticket(self, ticket_data):
        record_type = (
            ticket_data.get("fields", {}).get("signedTicket", {}).get("type", "")
        )
        raw_contents = (
            ticket_data.get("fields", {}).get("signedTicket", {}).get("value", "")
        )

        if record_type == "BYTES":
            raw_contents = b64decode(raw_contents)
        elif ticket_data.get("records", [])[0].get("reason", str) == "Record not found":
            return None, None
        else:
            print(f"Record type {record_type} not supported | Contact developer")
            return None, None

        return self._parse_ticket(ticket_data=raw_contents)

    def _parse_ticket(self, ticket_data):
        ticket_header = cparser.ticket_header(ticket_data)

        ticket_header_len = len(ticket_header)

        ticket_content_header = cparser.ticket_content_header(
            ticket_data[ticket_header.signer_length + ticket_header_len :]
        )

        match ticket_content_header.content_flags:
            case 0:
                self.log.info("CDHash is not revoked")
                self.is_revoked = False
            case 1:
                self.log.warning("CDhash is revoked!")
                self.is_revoked = True
            case _:
                self.log.error(
                    f"Unknown ticket content flag: '{ticket_content_header.content_flags}'"
                )

        return ticket_header, ticket_content_header

    def _create_heuristic(self, ticket_content, ticket_data):
        created_ts = ticket_data.get("created", {}).get("timestamp", -1)
        created = datetime.datetime.fromtimestamp(
            timestamp=created_ts / 1000.0, tz=datetime.UTC
        )
        modified_ts = ticket_data.get("modified", {}).get("timestamp", -1)
        modified = datetime.datetime.fromtimestamp(
            timestamp=modified_ts / 1000.0, tz=datetime.UTC
        )
        ticket_ts_epoch = ticket_content.content_timestamp
        ticket_ts = datetime.datetime.fromtimestamp(
            timestamp=ticket_ts_epoch, tz=datetime.UTC
        )

        if not self.is_revoked:
            return None

        if created == modified:
            reason = "Ad-hoc revocation."
            heur = Heuristic(1)
        elif created < modified:
            reason = "Notarisation was revoked at later date."
            heur = Heuristic(2)

        result = ResultSection(
            title_text=f"Revocation Details for CDHash '{self.cd_hash}'",
            body_format=BODY_FORMAT.KEY_VALUE,
            heuristic=heur,
            body=json.dumps(
                {
                    "Record Type": ticket_data.get("recordType"),
                    "Change Tag": ticket_data.get("recordChangeTag"),
                    "Is Deleted": ticket_data.get("deleted"),
                    "Ticket Creation": created.isoformat(),
                    "Ticket Modified": modified.isoformat(),
                    "Ticket Timestamp": ticket_ts.isoformat(),
                    "Is Revoked": self.is_revoked,
                    "Revocation Reason": reason,
                    "Description": heur.description,
                    "Mach-O SHA256 Hash": self.request.sha256,
                    "Mach-O File Name": self.request.file_name,
                    "Mach-O CD Hash": self.cd_hash,
                }
            ),
        )

        return result

    def execute(self, request: ServiceRequest) -> None:
        self.request: ServiceRequest = request
        # Retrieve proxy config from request and set it for the session object
        self.session.proxies.update(
            {"http": self.config.get("proxy"), "https": self.config.get("proxy")}
        )
        result = Result()

        cd_offset: int = self.request.file_contents.find(b"\xfa\xde\x0c\x02")
        if cd_offset == -1:
            self.log.warning("No cd offset found")
            return

        macho = machofile.UniversalMachO(data=self.request.file_contents)
        macho.parse()
        arches = macho.get_architectures()
        ticket_list = []
        cd_hashes = set()

        if len(arches) > 1:
            for value in macho.architectures.values():
                cd_hashes.add(parse_cd_data(macho_bytes=value.data))
        else:
            cd_hashes.add(parse_cd_data(macho_bytes=macho.data))

        for i in cd_hashes:
            ticket_list.append({i: self._query_cdhash(cdhash=i)})

        parsed_tickets = []
        for i in ticket_list:
            for k, v in i.items():
                self.cd_hash = k
                for ticket in v.get("records", []):
                    if ticket.get("serverErrorCode", None) == "NOT_FOUND":
                        continue
                    else:
                        ticket_header, ticket_content = self._process_ticket(ticket)
                        parsed_tickets.append((ticket_header, ticket_content, ticket))

                    result_section = self._create_heuristic(
                        ticket_content, ticket_data=ticket
                    )

                    if result_section:
                        result.add_section(result_section)

        if len(result.sections) > 0:
            self.request.result = result
