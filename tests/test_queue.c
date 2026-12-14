/* Link the real matrix scheduler and filter to a programmable XOF.
 * Each stream accepts 224 coefficients in its first two blocks, rejects
 * everything until its prescribed depth and finally accepts the last 32.
 * Every accepted value encodes the original input position and block. */
#include "lattice/matrix.h"
#include "lattice/shake.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static unsigned depth[16], dim;
static unsigned vec, scalar;

static unsigned id(const uint8_t *src, size_t n)
{
    assert(n == 34 && src[32] < dim && src[33] < dim);
    return src[33]*dim + src[32];
}
static unsigned code(unsigned s, unsigned b) { return 64*s + b; }
static void emit(unsigned s, unsigned b, uint8_t *out)
{
    if (b > 2 && b != depth[s]) {
        memset(out,0xff,168);
        return;
    }
    unsigned x = code(s,b);
    for (unsigned i=0; i<168; i+=3) {
        out[i] = (uint8_t)x;
        out[i+1] = (uint8_t)((x>>8) | (x<<4));
        out[i+2] = (uint8_t)(x>>4);
    }
}
void lat_shake128_init(lat_shake *s) { memset(s,0,sizeof *s); }
void lat_shake_absorb(lat_shake *s, const uint8_t *p, size_t n) { s->lanes[0]=id(p,n); }
void lat_shake_squeeze(lat_shake *s, uint8_t *p, size_t n)
{
    assert(n==168);
    ++scalar;
    emit((unsigned)s->lanes[0], (unsigned)++s->lanes[1], p);
}
void lat_shake128x4_init(lat_shake4 *ctx, const uint8_t *p[4], size_t n)
{
    for (unsigned j=0; j<4; ++j) {
        ctx->lanes[0][j]=id(p[j],n);
        ctx->lanes[1][j]=0;
    }
}
void lat_shake128x4_block(lat_shake4 *ctx, uint8_t *p[4])
{
    ++vec;
    for (unsigned j=0; j<4; ++j)
        emit((unsigned)ctx->lanes[0][j], (unsigned)++ctx->lanes[1][j],p[j]);
}
void lat_shake128x4_export(const lat_shake4 *ctx, unsigned j, lat_shake *out)
{
    assert(j<4);
    out->lanes[0]=ctx->lanes[0][j];
    out->lanes[1]=ctx->lanes[1][j];
}
void lat_shake128x4_import(lat_shake4 *ctx, const lat_shake *p[4])
{
    for (unsigned j=0; j<4; ++j) {
        ctx->lanes[0][j]=p[j]->lanes[0];
        ctx->lanes[1][j]=p[j]->lanes[1];
    }
}

static lat_work run(unsigned policy, unsigned tr)
{
    static const uint8_t rho[32]={0};
    uint16_t out[4096];
    lat_work w;
    vec=scalar=0;
    assert(lat_matrix(out,rho,dim,tr,policy,&w)==0);
    assert(w.scalar_calls==scalar && w.vector_calls==vec);
    unsigned sum=0;
    for (unsigned a=0; a<dim*dim; ++a) {
        unsigned s=tr ? a%dim*dim+a/dim : a;
        assert(w.blocks[a]==depth[s]);
        sum += depth[s];
        for (unsigned j=0; j<256; ++j)
            assert(out[a*256+j] == code(s,j<112 ? 1 : j<224 ? 2 : depth[s]));
    }
    assert(w.useful_blocks==sum && scalar+vec*4>=sum);
    if (policy==LAT_PACKED || policy==LAT_SCALAR)
        assert(scalar+vec*4==sum);
    unsigned base = policy==LAT_SCALAR ? dim*dim : dim*dim/4 + dim*dim%4;
    assert(w.refills==scalar+vec-3*base);
    return w;
}
int main(void)
{
    dim=4;
    for (unsigned mask=0; mask<65536u; ++mask) {
        unsigned extra=0;
        for (unsigned i=0; i<16; ++i) {
            depth[i]=3+((mask>>i)&1u);
            extra+=depth[i]-3;
        }
        lat_work w=run(LAT_PACKED,0);
        assert(w.vector_calls==12+extra/4 && w.scalar_calls==extra%4);
    }
    unsigned rng=1;
    for (dim=2; dim<=4; ++dim) {
        for (unsigned case_id=0; case_id<128; ++case_id) {
            for (unsigned i=0; i<dim*dim; ++i) {
                rng=1664525u*rng+1013904223u;
                depth[i]=3+(rng>>28);
            }
            for (unsigned p=0; p<=LAT_TILED; ++p) {
                lat_work a=run(p,0), b=run(p,1);
                if (p==LAT_TILED) {
                    assert(a.vector_calls==b.vector_calls);
                    assert(a.scalar_calls==b.scalar_calls);
                }
            }
        }
    }
    puts("Queue: 65536 refill masks and 3072 multi-depth schedule checks passed");
    return 0;
}
