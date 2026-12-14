/* Verify detached pure ML-DSA signatures. The public key is supplied by the
 * caller. No certificate processing, message buffering or OpenSSL dependency. */
#include "lattice/stream.h"
#include <stdio.h>
#include <string.h>
#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#endif

enum { BAD_INPUT = 2, DER_HEADER = 22, KEY_LIMIT = 3700, MAX_SIG = 4627 };
struct profile {
    const char *name;
    unsigned level;
    uint8_t oid;
    size_t pk, sig;
};
static const struct profile profiles[] = {
    {"44", 44, 0x11, 1312, 2420},
    {"65", 65, 0x12, 1952, 3309},
    {"87", 87, 0x13, 2592, 4627}
};

static int usage(FILE *out, int code)
{
    fputs("usage: lattice-verify [--raw] [--context-hex HEX] LEVEL KEY SIGNATURE MESSAGE\n"
          "LEVEL is 44, 65 or 87. KEY is a DER or PEM public key unless --raw is set.\n"
          "Use - for MESSAGE to read binary data from standard input.\n", out);
    return code;
}

static int error(const char *message)
{
    fprintf(stderr, "lattice-verify: %s\n", message);
    return BAD_INPUT;
}

static int hex_digit(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1;
}

static int parse_context(const char *s, uint8_t *out, size_t *len)
{
    while (*s) {
        int a = hex_digit(*s++);
        int b = hex_digit(*s++);
        if (a < 0 || b < 0 || *len == 255) return 0;
        out[(*len)++] = (uint8_t)(a * 16 + b);
    }
    return 1;
}

static int base64_digit(uint8_t c)
{
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

static int newline(const uint8_t **p, const uint8_t *end)
{
    if (*p < end && **p == '\r') ++*p;
    if (*p == end || **p != '\n') return 0;
    ++*p;
    return 1;
}

/* Accept one PUBLIC KEY object with 64-column base64 and canonical padding.
 * Every output byte falls strictly behind the current input position. */
static int decode_pem(uint8_t *buf, size_t len, size_t expected)
{
    static const char begin[] = "-----BEGIN PUBLIC KEY-----";
    static const char finish[] = "-----END PUBLIC KEY-----";
    const uint8_t *p = buf, *end = buf + len;
    if (len < sizeof(begin) - 1 || memcmp(p, begin, sizeof(begin) - 1)) return 0;
    p += sizeof(begin) - 1;

    size_t digits = (8 * expected + 5) / 6;
    size_t total = (digits + 3) & ~(size_t)3;
    size_t written = 0;
    unsigned bits = 0, pending = 0;
    for (size_t i = 0; i < total; ++i) {
        if (i % 64 == 0 && !newline(&p, end)) return 0;
        if (p == end) return 0;
        if (i >= digits) {
            if (*p++ != '=') return 0;
            continue;
        }
        int d = base64_digit(*p++);
        if (d < 0) return 0;
        pending = (pending << 6) | (unsigned)d;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            buf[written++] = (uint8_t)(pending >> bits);
            pending &= (1u << bits) - 1;
        }
    }
    if (pending || written != expected || !newline(&p, end) ||
        (size_t)(end - p) < sizeof(finish) - 1 || memcmp(p, finish, sizeof(finish) - 1))
        return 0;
    p += sizeof(finish) - 1;
    return p == end || (newline(&p, end) && p == end);
}

static const uint8_t *public_key(uint8_t *buf, size_t len, const struct profile *p, int raw)
{
    if (raw) return len == p->pk ? buf : NULL;
    /* RFC 9881 SubjectPublicKeyInfo has only one valid DER prefix per level.
     * AlgorithmIdentifier parameters are absent and the BIT STRING has no
     * unused bits. Check all tags, lengths and OID bytes before exposing pk. */
    const size_t outer = p->pk + DER_HEADER - 4, inner = p->pk + 1;
    const uint8_t prefix[DER_HEADER] = {
        0x30, 0x82, (uint8_t)(outer >> 8), (uint8_t)outer,
        0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03,
        p->oid, 0x03, 0x82, (uint8_t)(inner >> 8), (uint8_t)inner, 0
    };
    const size_t expected = DER_HEADER + p->pk;
    if (len && buf[0] == '-') {
        if (!decode_pem(buf, len, expected)) return NULL;
    } else if (len != expected) return NULL;
    return memcmp(buf, prefix, DER_HEADER) ? NULL : buf + DER_HEADER;
}

/* The caller requests one byte beyond the largest acceptable length. */
static int read_bounded(const char *path, uint8_t *buf, size_t cap, size_t *n)
{
    FILE *in = fopen(path, "rb");
    if (!in) return 0;
    *n = fread(buf, 1, cap, in);
    int ok = !ferror(in) && (*n == cap || feof(in));
    return fclose(in) == 0 && ok;
}

static int absorb_message(lat_stream *s, const char *path)
{
    uint8_t chunk[1024];
    FILE *in = !strcmp(path, "-") ? stdin : fopen(path, "rb");
    if (!in) return 0;
#ifdef _WIN32
    if (in == stdin && _setmode(_fileno(stdin), _O_BINARY) == -1) return 0;
#endif
    int ok = 1;
    size_t n;
    while ((n = fread(chunk, 1, sizeof(chunk), in)) != 0) {
        if (lat_stream_update(s, chunk, n) != 0) {
            ok = 0;
            break;
        }
    }
    if (ferror(in) || !feof(in)) ok = 0;
    if (in != stdin && fclose(in)) ok = 0;
    return ok;
}

int main(int argc, char **argv)
{
    const struct profile *profile = NULL;
    uint8_t key[KEY_LIMIT + 1], sig[MAX_SIG + 1], context[255] = {0};
    uint64_t workspace[LAT_TINY_COMPACT_BYTES / sizeof(uint64_t)];
    lat_stream stream;
    size_t keylen, siglen, ctxlen = 0;
    int raw = 0, have_context = 0, i = 1;
    if (argc == 2 && !strcmp(argv[1], "--help")) return usage(stdout, 0);
    while (i < argc && argv[i][0] == '-') {
        const char *opt = argv[i++];
        if (!raw && !strcmp(opt, "--raw")) {
            raw = 1;
        } else if (!have_context && !strcmp(opt, "--context-hex") && i < argc) {
            have_context = 1;
            if (!parse_context(argv[i++], context, &ctxlen))
                return error("expected up to 255 context bytes in hexadecimal");
        } else return usage(stderr, BAD_INPUT);
    }
    if (argc - i != 4) return usage(stderr, BAD_INPUT);
    for (size_t j = 0; j < sizeof(profiles) / sizeof(profiles[0]); ++j)
        if (!strcmp(argv[i], profiles[j].name)) profile = &profiles[j];
    if (!profile || !strcmp(argv[i+1], "-") || !strcmp(argv[i+2], "-"))
        return usage(stderr, BAD_INPUT);

    if (!read_bounded(argv[i+1], key, sizeof(key), &keylen))
        return error("cannot read public key");
    const uint8_t *pk = public_key(key, keylen, profile, raw);
    if (!pk) return error("unexpected public key format or level");
    if (!read_bounded(argv[i+2], sig, profile->sig + 1, &siglen))
        return error("cannot read detached signature");
    int result = 0;
    if (siglen == profile->sig) {
        if (lat_stream_init(&stream, profile->level, pk, profile->pk, context, ctxlen))
            return error("cannot initialize verifier");
        if (!absorb_message(&stream, argv[i+3])) return error("cannot read or process message");
        result = lat_stream_final(&stream, sig, siglen, workspace, sizeof(workspace),
                                  LAT_TINY_COMPACT);
        if (result != 0 && result != 1) return error("verification API failure");
    }
    if (puts(result ? "valid" : "invalid") == EOF || fflush(stdout))
        return error("cannot write result");
    return result ? 0 : 1;
}
