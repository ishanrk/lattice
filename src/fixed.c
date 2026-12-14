/* Verify using a public key expanded once by the provisioner. */
#include "lattice/fixed.h"
#include "tiny_internal.h"

/* Restart SHAKE256 on exactly the first 64 bytes of the previous output.
 * All eight prefix lanes are full, including on big endian hosts. */
static void fixed_prefix(uint64_t *s)
{
    for (unsigned i = 8; i < 25; ++i)
        s[i] = 0;
}

/* One coefficient of A*z. The matrix words are canonical uint32_t values
 * in little endian. Reading just the low three bytes also bounds products
 * if a caller accidentally provides a damaged image. */
static TINY_SEPARATE uint32_t fixed_product(const params *p, const uint8_t *a,
                                            const uint8_t *z, unsigned i)
{
    int32_t gamma = 1 << (p->bits - 1);
    int64_t sum = 0;
    for (unsigned col = 0; col < p->l; ++col) {
        for (unsigned j = 0; j < N; ++j) {
            int32_t x = gamma - (int32_t)field(z, j, p->bits);
            int32_t y = (int32_t)load(a + 4 * ((i - j) & 255));
            sum += (int64_t)(j > i ? -x : x) * y;
        }
        a += N * 4;
        z += p->bits * 32u;
    }
    /* |sum| < 2^54. Add a multiple of q to make the result positive.
     * Each radix-256 step fits a word, avoiding a 64-bit division helper. */
    uint64_t u = (uint64_t)sum + ((uint64_t)Q << 32);
    uint32_t acc = (uint32_t)(u >> 48);
    for (unsigned j = 48; j; j -= 8)
        acc = ((acc << 8) | (uint8_t)(u >> (j - 8))) % Q;
    return acc;
}

int lat_fixed_verify(const lat_fixed_request *r, void *workspace, size_t size)
{
    if (!r || !r->key || r->keylen < 8 || !r->sig || (!r->msg && r->msglen) ||
        (!r->ctx && r->ctxlen) || r->ctxlen > 255 || !workspace ||
        ((uintptr_t)workspace & 7) || size < LAT_FIXED_BYTES)
        return -1;
    const uint8_t *key = r->key;
    unsigned level = key[4];
    const params *p = level == 44 ? &p44 : level == 65 ? &p65 : level == 87 ? &p87 : NULL;
    if (!p || key[0] != 'L' || key[1] != 'F' || key[2] != 'K' || key[3] != '1' ||
        key[5] || key[6] || key[7])
        return -1;
    const size_t pklen = 32u + 320u * p->k;
    if (r->keylen != 8 + pklen + 1024u * p->k * p->l)
        return -1;
    if (r->siglen != p->seed + 32u * p->bits * p->l + p->omega + p->k)
        return 0;
    const uint8_t *pk = key + 8, *z = r->sig + p->seed;
    const uint8_t *h = z + 32u * p->bits * p->l;
    if (!valid_encoding(p, z, h))
        return 0;
    uint64_t *s = workspace;
    uint8_t *c = (uint8_t *)workspace + 200;
    challenge(s, r->sig, p, c);

    uint8_t prefix[2] = {0, (uint8_t)r->ctxlen};
    unsigned pos = 0;
    tiny_init(s);
    tiny_absorb(s, &pos, RATE_H, pk, pklen);
    tiny_final(s, pos, RATE_H);
    fixed_prefix(s);
    pos = 64;
    tiny_absorb(s, &pos, RATE_H, prefix, 2);
    tiny_absorb(s, &pos, RATE_H, r->ctx, r->ctxlen);
    tiny_absorb(s, &pos, RATE_H, r->msg, r->msglen);
    tiny_final(s, pos, RATE_H);
    fixed_prefix(s);
    pos = 64;

    unsigned cursor = 0, bits = level == 44 ? 6 : 4;
    for (unsigned row = 0; row < p->k; ++row) {
        const uint8_t *a = pk + pklen + row * p->l * 1024u;
        unsigned pending = 0, nbits = 0;
        for (unsigned i = 0; i < N; ++i) {
            uint32_t v = fixed_product(p, a, z, i);
            unsigned hint = cursor < h[p->omega + row] && h[cursor] == i;
            cursor += hint;
            uint32_t w = subtract_ct(v, pk + 32 + 320 * row, c, p->tau, i);
            pending |= high(w, hint, bits == 6 ? 44 : 16) << nbits;
            nbits += bits;
            if (nbits >= 8) {
                uint8_t byte = (uint8_t)pending;
                tiny_absorb(s, &pos, RATE_H, &byte, 1);
                nbits -= 8;
                pending >>= 8;
            }
        }
    }
    tiny_final(s, pos, RATE_H);
    unsigned diff = 0;
    for (unsigned j = 0; j < p->seed; ++j)
        diff |= r->sig[j] ^ tiny_byte(s, j);
    return diff == 0;
}
