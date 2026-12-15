from enum import UNIQUE, Enum, verify
from hashlib import sha1, sha256, sha384

from codedir.c_defs import cmacho


@verify(UNIQUE)
class CDHashTypes(Enum):
    SHA1 = 1
    SHA256 = 2
    SHA256Trunc = 3
    SHA384 = 4


def parse_cd_data(macho_bytes):
    super_blob_offset = macho_bytes.find(b"\xfa\xde\x0c\xc0")
    cs_super_blob = cmacho.CS_SuperBlob(macho_bytes[super_blob_offset:])
    cd_offset = 0

    for i in range(cs_super_blob.count):
        blob = cmacho.CS_BlobIndex(macho_bytes[super_blob_offset + 12 + (i * 8) :])
        if blob.type != 0:
            continue
        cd_offset: int = blob.offset

    cs_codedir = cmacho.CodeDirectory(macho_bytes[super_blob_offset + cd_offset :])
    # Code Directory hash consists of the entire CD Blob; which is offset + CD length
    cd_data = macho_bytes[
        super_blob_offset + cd_offset : super_blob_offset
        + cd_offset
        + cs_codedir.length
    ]

    match cs_codedir.hashType:
        case CDHashTypes.SHA1.value:
            cd_hash = sha1(string=cd_data).hexdigest()
        case CDHashTypes.SHA256.value:
            cd_hash = sha256(string=cd_data).hexdigest()
        case CDHashTypes.SHA256Trunc.value:
            cd_hash = sha256(string=cd_data).hexdigest()[:20]
        case CDHashTypes.SHA384.value:
            cd_hash = sha384(string=cd_data).hexdigest()
        case _:
            print(f"Unknown hash type {cs_codedir.hashType}")
            cd_hash = "Unknown // Invalid Hash Type"

    return cd_hash
