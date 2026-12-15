from dissect.cstruct import cstruct

cparser = cstruct()
cparser.load("""
// based on work by: https://www.mothersruin.com/software/Archaeology/reverse/tickets.html
struct ticket_header
{
    uint32_t magic;              // 0x68633873 ("s8ch")
    uint32_t version;            // 0x00000001
    uint32_t signer_length;      // DER-encoded SEQUENCE of signing certificate ("Software Ticket Signing") plus intermediate
    uint32_t content_length;     // struct ticket_content_header + one or more struct ticket_content_cdhash
};

struct ticket_content_header
{
    uint32_t magic;              // 0x6B743867 ("g8tk")
    uint16_t cdhash_type;        // from SecCSDigestAlgorithm (e.g. 0x02 for SHA256)
    uint16_t cdhash_length;      // size of each hash (e.g. 0x14 [20 bytes] for SHA256 as truncated)
    uint32_t cdhash_count;       // number of hashes in ticket (e.g. one for each notarized code object)
    uint32_t content_flags;
    uint64_t content_timestamp;  // notarization time as seconds since 1-1-1970 (e.g. 0x5F3EA5A7 or 2020-08-20 16:32:39 UTC)
};

struct ticket_content_cdhash
{
    uint8_t cdhash_type;                           // SecCSDigestAlgorithm (overrides ticket_cdhash_type)
    uint8_t cdhash_digest[ ticket_cdhash_length ]; // the digest data
};

""")

cmacho = cstruct(endian=">")
cmacho.load("""
typedef struct {
	uint32_t magic;                                 /* magic number (CSMAGIC_CODEDIRECTORY) */
	uint32_t length;                                /* total length of CodeDirectory blob */
	uint32_t version;                               /* compatibility version */
	uint32_t flags;                                 /* setup and mode flags */
	uint32_t hashOffset;                            /* offset of hash slot element at index zero */
	uint32_t identOffset;                           /* offset of identifier string */
	uint32_t nSpecialSlots;                         /* number of special hash slots */
	uint32_t nCodeSlots;                            /* number of ordinary (code) hash slots */
	uint32_t codeLimit;                             /* limit to main image signature range */
	uint8_t hashSize;                               /* size of each hash in bytes */
	uint8_t hashType;                               /* type of hash (cdHashType* constants) */
	uint8_t platform;                               /* platform identifier; zero if not platform binary */
	uint8_t pageSize;                               /* log2(page size in bytes); 0 => infinite */
	uint32_t spare2;                                /* unused (must be zero) */
} CodeDirectory;

typedef struct {
	uint32_t magic;                                 /* magic number */
	uint32_t length;                                /* total length of SuperBlob */
	uint32_t count;                                 /* number of index entries following */
	/*CS_BlobIndex index[length * 1];                  (count) entries */
} CS_SuperBlob;

typedef struct {
	uint32_t type;                                  /* type of entry */
	uint32_t offset;                                /* offset of entry */
} CS_BlobIndex;

""")
