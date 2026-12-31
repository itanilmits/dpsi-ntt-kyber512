/* ML-KEM-512 known-answer firmware for Cortex-M4 (QEMU mps2-an386).
   Same source for both builds: VARIANT = "ref" (PQClean reference) or "dpsi" (DPSI-NTT v2).
   Test i uses coins = SHAKE-128("DPSINTT-KAT" || i, 96) = d || z || m, so the host can
   recompute every value with kyber-py (FIPS 203) and compare byte by byte.
   Output per test: i SHA3-256(ek) SHA3-256(dk) SHA3-256(c) SHA3-256(K) decaps_ok tamper_rejected */
#include <stdint.h>
#include <string.h>
#include "kem.h"
#include "fips202.h"
#include "platform.h"

#ifndef NTESTS
#define NTESTS 25
#endif
#ifndef VARIANT
#define VARIANT "?"
#endif

static uint8_t pk[PQCLEAN_MLKEM512_CLEAN_CRYPTO_PUBLICKEYBYTES];
static uint8_t sk[PQCLEAN_MLKEM512_CLEAN_CRYPTO_SECRETKEYBYTES];
static uint8_t ct[PQCLEAN_MLKEM512_CLEAN_CRYPTO_CIPHERTEXTBYTES];
static uint8_t ss[32], ss2[32], ss3[32];

static void put_hash(const uint8_t *x, size_t n) {
    uint8_t h[32];
    sha3_256(h, x, n);
    plat_puts(" ");
    plat_hex(h, 32);
}

int main(void) {
    static const char label[] = "DPSINTT-KAT";
    uint8_t in[sizeof label], coins[96];
    unsigned i, fails = 0;

    plat_puts("ML-KEM-512 Cortex-M4 variant=" VARIANT "\n");
    for (i = 0; i < NTESTS; i++) {
        memcpy(in, label, sizeof label - 1);
        in[sizeof label - 1] = (uint8_t)i;
        shake128(coins, sizeof coins, in, sizeof in);

        PQCLEAN_MLKEM512_CLEAN_crypto_kem_keypair_derand(pk, sk, coins);
        PQCLEAN_MLKEM512_CLEAN_crypto_kem_enc_derand(ct, ss, pk, coins + 64);
        PQCLEAN_MLKEM512_CLEAN_crypto_kem_dec(ss2, ct, sk);
        int dec_ok = memcmp(ss, ss2, 32) == 0;
        ct[0] ^= 1;
        PQCLEAN_MLKEM512_CLEAN_crypto_kem_dec(ss3, ct, sk);
        int rej_ok = memcmp(ss, ss3, 32) != 0;
        ct[0] ^= 1;
        fails += !dec_ok + !rej_ok;

        plat_uint(i);
        put_hash(pk, sizeof pk);
        put_hash(sk, sizeof sk);
        put_hash(ct, sizeof ct);
        plat_puts(" ");
        plat_hex(ss, 32);
        plat_puts(dec_ok ? " 1" : " 0");
        plat_puts(rej_ok ? " 1\n" : " 0\n");
    }
    plat_puts(fails ? "RESULT FAIL\n" : "RESULT PASS\n");
    return fails ? 1 : 0;
}
