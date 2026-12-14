/* Binary pipe for the pinned public vectors in run.py. Test data only. */
#include "mlkem_native.h"
#include <stdio.h>
#include <stdlib.h>

extern unsigned replay_policy, replay_calls[2];
extern uint8_t replay_trace[4][2];
extern void replay_matrix_pair(const uint8_t rho[MLKEM_SYMBYTES]);

#define LEVEL MLK_CONFIG_PARAMETER_SET
#define READ(x) do { if (fread((x), 1, sizeof(x), stdin) != sizeof(x)) return 2; } while (0)
#define WRITE(x) do { if (fwrite((x), 1, sizeof(x), stdout) != sizeof(x)) return 3; } while (0)

static int called(unsigned normal, unsigned transposed)
{
    return replay_calls[0] == normal && replay_calls[1] == transposed;
}

int main(void)
{
    uint8_t coins[2 * MLKEM_SYMBYTES], m[MLKEM_SYMBYTES];
    uint8_t ek[MLKEM_PUBLICKEYBYTES(LEVEL)], dk[MLKEM_SECRETKEYBYTES(LEVEL)];
    uint8_t ct[MLKEM_CIPHERTEXTBYTES(LEVEL)], modified[MLKEM_CIPHERTEXTBYTES(LEVEL)];
    uint8_t ss[MLKEM_BYTES], valid[MLKEM_BYTES], rejected[MLKEM_BYTES];

    for (;;) {
        int policy = fgetc(stdin);
        if (policy == EOF) break;
        replay_policy = (unsigned)policy;
        replay_calls[0] = replay_calls[1] = 0;
        if (policy == 0xff) {
            uint8_t rho[MLKEM_SYMBYTES];
            READ(rho);
            replay_matrix_pair(rho);
            if (!called(1, 1))
                return 8;
            WRITE(replay_trace[0]);
            WRITE(replay_trace[1]);
            continue;
        }
        READ(coins);
        READ(m);
        READ(modified);
        if (mlkem_keypair_derand(ek, dk, coins) || !called(1, 0))
            return 4;
        if (mlkem_enc_derand(ct, ss, ek, m) || !called(1, 1))
            return 5;
        if (mlkem_dec(valid, ct, dk) || !called(1, 2))
            return 6;
        if (mlkem_dec(rejected, modified, dk) || !called(1, 3))
            return 7;
        WRITE(ek);
        WRITE(dk);
        WRITE(ct);
        WRITE(ss);
        WRITE(valid);
        WRITE(rejected);
        WRITE(replay_trace);
    }
    return ferror(stdin) || fflush(stdout) != 0;
}
