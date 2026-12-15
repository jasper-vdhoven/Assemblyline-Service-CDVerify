# Assemblyline Service Code Signature Verify

Assemblyline service to verify code signature(s) of Mach-O binaries through their CD hashes. The CDHash is the hash
of the Code Directory load command found in Mach-O binaries. This CDHash is unique to a given binary and can be used by
Apple to block malicious binaries from executing.

Checks are performed against Apple's Notary service API endpoint and indicate whether a CDhash is either: unknown,
valid or has been revoked. These values have the following meaning:

- Unknown: The CDHash is likely for an ad-hoc signed binary of which Apple has not given a verdict in either direction.
- Valid: The CDHash belongs to a notarised app which is most likely safe, until Apple revokes the notary ticket.
- Revoked: The CDHash belongs to a binary which Apple deemed malicious. This can be either a previously notarised app or
  an ad-hoc signed binary.

# Sources

- OBTS v8 talk by Ferdous Saljooki from Jamf; https://youtu.be/2IaqyN3NO_0?t=2813
- Research on notarization tickets by Mothers
  Ruin; https://www.mothersruin.com/software/Archaeology/reverse/tickets.html
