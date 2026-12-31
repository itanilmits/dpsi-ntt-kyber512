/* DPSINTT on the real NUCLEO-L4R5ZI (STM32L4R5ZI, Cortex-M4): Real Kyber-512 (PQClean reference C)
   vs Kyber-512 with DPSI-NTT v2 (dpsi/ntt.c, poly.c, polyvec.c, indcpa.c). Same sources as the
   QEMU/Unicorn experiment; only the board platform layer differs.
     1. #KAT    : app/kat_main.c (25 FIPS 203 derandomised tests) - must equal results/qemu_<variant>.log
     2. #POLY   : on-board correctness, NPOLY random + 4 worst-case inputs, compared with a schoolbook
                  negacyclic product mod q computed on the board:
                    POLY,mul_k2,<tests>,<exact>      A0*B0 + A1*B1 via 4 poly_ntt + basemul_acc + invntt
                    POLY,ntt_inv_roundtrip,<tests>,<exact>   invntt(ntt(a)) = a * R (mod q)
                  plus the largest |coefficient| seen after each stage (int16 head-room)
     3. #KEM    : NKEM fresh key pairs: decaps recovers K, tampered ciphertext implicitly rejected
     4. #BENCH  : BENCH,<name>,<runs>,<min>,<median>,<max>   DWT_CYCCNT, minus measurement overhead
     5. #STACK  : STACK,<name>,<bytes>   stack high-water mark of one call (painted-stack method)
   Clock: 16 MHz / 0 wait states (default) or 120 MHz / 5 wait states + ART caches (-DCLOCK_120MHZ). */
#include <stdint.h>
#include <string.h>
#include "platform.h"
#include "kem.h"
#include "params.h"
#include "poly.h"
#include "polyvec.h"
#include "ntt.h"
#include "fips202.h"

#ifndef VARIANT
#define VARIANT "?"
#endif
#define RUNS 101
#define NPOLY 1000
#define NKEM 100
#define Q 3329

int kat_main(void);

static poly pa, pr, pt;
static polyvec va, vb, vas, vbs;
static uint8_t pk[PQCLEAN_MLKEM512_CLEAN_CRYPTO_PUBLICKEYBYTES];
static uint8_t sk[PQCLEAN_MLKEM512_CLEAN_CRYPTO_SECRETKEYBYTES];
static uint8_t ct[PQCLEAN_MLKEM512_CLEAN_CRYPTO_CIPHERTEXTBYTES];
static uint8_t ss[32], ss2[32], coins[96];
static uint32_t cyc[RUNS], overhead;
static uint32_t st = 0x13579BDFu;
static int32_t ref[256];
static unsigned peak_ntt, peak_bm, peak_inv;

static uint32_t xs(void) { st ^= st << 13; st ^= st >> 17; st ^= st << 5; return st; }

/* coefficients in (-q, q): the input range of the Kyber NTT */
static void fill_poly(poly *p) {
    for (unsigned i = 0; i < 256; i++) p->coeffs[i] = (int16_t)((int32_t)(xs() % (2 * Q - 1)) - (Q - 1));
}

static void fill_const(poly *p, int kind) {
    for (unsigned i = 0; i < 256; i++)
        p->coeffs[i] = (int16_t)(kind == 0 ? Q - 1 : kind == 1 ? -(Q - 1) : kind == 2 ? ((i & 1) ? Q - 1 : -(Q - 1)) : 0);
}

static int32_t modq(int32_t v) { v %= Q; return v < 0 ? v + Q : v; }

/* ref += a * b in Z_q[x]/(x^256 + 1), on the board */
static void schoolbook_acc(const poly *a, const poly *b) {
    for (unsigned i = 0; i < 256; i++) {
        int32_t ai = modq(a->coeffs[i]);
        for (unsigned j = 0; j < 256; j++) {
            int32_t p = (ai * modq(b->coeffs[j])) % Q;
            unsigned k = i + j;
            if (k < 256) ref[k] += p; else ref[k - 256] -= p;
        }
        if ((i & 7) == 7) for (unsigned k = 0; k < 256; k++) ref[k] %= Q;   /* keep |ref| < 2^31 */
    }
}

static unsigned peak(const poly *p) {
    unsigned m = 0;
    for (unsigned i = 0; i < 256; i++) {
        int v = p->coeffs[i] < 0 ? -p->coeffs[i] : p->coeffs[i];
        if ((unsigned)v > m) m = (unsigned)v;
    }
    return m;
}

static void upd(unsigned *m, unsigned v) { if (v > *m) *m = v; }

/* A0*B0 + A1*B1 through the transform path used by ML-KEM encaps (polyvec_basemul_acc + invntt) */
static int mul_k2_exact(void) {
    unsigned i;
    vas = va; vbs = vb;
    for (i = 0; i < 2; i++) {
        PQCLEAN_MLKEM512_CLEAN_poly_ntt(&vas.vec[i]); PQCLEAN_MLKEM512_CLEAN_poly_ntt(&vbs.vec[i]);
        upd(&peak_ntt, peak(&vas.vec[i])); upd(&peak_ntt, peak(&vbs.vec[i]));
    }
    PQCLEAN_MLKEM512_CLEAN_polyvec_basemul_acc_montgomery(&pr, &vas, &vbs);
    upd(&peak_bm, peak(&pr));
    PQCLEAN_MLKEM512_CLEAN_poly_invntt_tomont(&pr);
    upd(&peak_inv, peak(&pr));
    memset(ref, 0, sizeof ref);
    schoolbook_acc(&va.vec[0], &vb.vec[0]);
    schoolbook_acc(&va.vec[1], &vb.vec[1]);
    for (i = 0; i < 256; i++)
        if (modq(pr.coeffs[i]) != modq(ref[i])) return 0;
    return 1;
}

/* invntt(ntt(a)) = a * 2^16 mod q (PQClean convention: invntt_tomont).
   reduced = 1: Barrett-reduce between the transforms (|x| <= q/2, the input contract of the DPSI
   inverse NTT, which the KEM always meets because basemul_acc output is reduced).
   reduced = 0: feed the poly_ntt output directly (the reference accepts any int16; DPSI does not). */
static int roundtrip_exact(int reduced) {
    pt = pa;
    PQCLEAN_MLKEM512_CLEAN_poly_ntt(&pt);
    if (reduced) PQCLEAN_MLKEM512_CLEAN_poly_reduce(&pt);
    PQCLEAN_MLKEM512_CLEAN_poly_invntt_tomont(&pt);
    for (unsigned i = 0; i < 256; i++)
        if (modq(pt.coeffs[i]) != modq((int32_t)pa.coeffs[i] * 2285)) return 0;   /* 2^16 mod q = 2285 */
    return 1;
}

static unsigned poly_checks(void) {
    unsigned i, ok_mul = 0, ok_rt = 0, ok_raw = 0, n = NPOLY + 4;
    for (i = 0; i < n; i++) {
        if (i < NPOLY) {
            fill_poly(&va.vec[0]); fill_poly(&va.vec[1]); fill_poly(&vb.vec[0]); fill_poly(&vb.vec[1]);
            fill_poly(&pa);
        } else {                                   /* worst cases: all q-1, all -(q-1), alternating, zero */
            int k = (int)(i - NPOLY);
            fill_const(&va.vec[0], k); fill_const(&va.vec[1], k);
            fill_const(&vb.vec[0], k); fill_const(&vb.vec[1], k == 2 ? 2 : k);
            fill_const(&pa, k);
        }
        ok_mul += (unsigned)mul_k2_exact();
        ok_rt += (unsigned)roundtrip_exact(1);
        ok_raw += (unsigned)roundtrip_exact(0);
    }
    plat_puts("POLY,mul_k2,"); plat_uint(n); plat_puts(","); plat_uint(ok_mul); plat_puts("\n");
    plat_puts("POLY,ntt_inv_roundtrip,"); plat_uint(n); plat_puts(","); plat_uint(ok_rt); plat_puts("\n");
    /* informational (not a KEM path, not counted as a failure): invntt on unreduced input */
    plat_puts("POLY,ntt_inv_roundtrip_unreduced_input,"); plat_uint(n); plat_puts(","); plat_uint(ok_raw); plat_puts("\n");
    plat_puts("PEAK,after_poly_ntt,"); plat_uint(peak_ntt); plat_puts("\n");
    plat_puts("PEAK,after_basemul_acc,"); plat_uint(peak_bm); plat_puts("\n");
    plat_puts("PEAK,after_invntt,"); plat_uint(peak_inv); plat_puts("\n");
    return (2 * n - ok_mul - ok_rt);
}

static void kem_coins(unsigned i) {
    static const char label[] = "DPSINTT-BOARD";
    uint8_t in[sizeof label + 1];
    memcpy(in, label, sizeof label - 1);
    in[sizeof label - 1] = (uint8_t)i; in[sizeof label] = (uint8_t)(i >> 8);
    shake128(coins, sizeof coins, in, sizeof in);
}

static unsigned kem_checks(void) {
    unsigned i, dec = 0, rej = 0;
    for (i = 0; i < NKEM; i++) {
        kem_coins(1000 + i);
        PQCLEAN_MLKEM512_CLEAN_crypto_kem_keypair_derand(pk, sk, coins);
        PQCLEAN_MLKEM512_CLEAN_crypto_kem_enc_derand(ct, ss, pk, coins + 64);
        PQCLEAN_MLKEM512_CLEAN_crypto_kem_dec(ss2, ct, sk);
        dec += memcmp(ss, ss2, 32) == 0;
        ct[xs() % sizeof ct] ^= (uint8_t)(1u << (xs() & 7));                 /* flip one random bit */
        PQCLEAN_MLKEM512_CLEAN_crypto_kem_dec(ss2, ct, sk);
        rej += memcmp(ss, ss2, 32) != 0;
    }
    plat_puts("KEM,"); plat_uint(NKEM); plat_puts(","); plat_uint(dec); plat_puts(","); plat_uint(rej); plat_puts("\n");
    return 2 * NKEM - dec - rej;
}

static void report(const char *name) {
    unsigned i, j;
    for (i = 1; i < RUNS; i++) {
        uint32_t v = cyc[i];
        for (j = i; j > 0 && cyc[j - 1] > v; j--) cyc[j] = cyc[j - 1];
        cyc[j] = v;
    }
    plat_puts("BENCH,"); plat_puts(name); plat_puts(","); plat_uint(RUNS); plat_puts(",");
    plat_uint(cyc[0]); plat_puts(","); plat_uint(cyc[RUNS / 2]); plat_puts(",");
    plat_uint(cyc[RUNS - 1]); plat_puts("\n");
}

#define TIME(SETUP, CALL)                                          \
    do {                                                           \
        for (unsigned r_ = 0; r_ < RUNS; r_++) {                   \
            SETUP;                                                 \
            uint32_t t0_ = plat_cycles();                          \
            CALL;                                                  \
            uint32_t t1_ = plat_cycles();                          \
            cyc[r_] = t1_ - t0_ - overhead;                        \
        }                                                          \
    } while (0)

static void calibrate(void) {
    uint32_t best = 0xFFFFFFFFu;
    for (unsigned r = 0; r < 64; r++) {
        uint32_t t0 = plat_cycles();
        __asm__ volatile("" ::: "memory");
        uint32_t t1 = plat_cycles();
        if (t1 - t0 < best) best = t1 - t0;
    }
    overhead = best;
}

static void fill_vecs(void) {
    fill_poly(&va.vec[0]); fill_poly(&va.vec[1]); fill_poly(&vb.vec[0]); fill_poly(&vb.vec[1]);
}

/* encaps-style row: two key polynomials and two vector polynomials to NTT, multiply-accumulate, back */
static void mul_k2_pipeline(void) {
    for (unsigned i = 0; i < 2; i++) {
        PQCLEAN_MLKEM512_CLEAN_poly_ntt(&va.vec[i]); PQCLEAN_MLKEM512_CLEAN_poly_ntt(&vb.vec[i]);
    }
    PQCLEAN_MLKEM512_CLEAN_polyvec_basemul_acc_montgomery(&pr, &va, &vb);
    PQCLEAN_MLKEM512_CLEAN_poly_invntt_tomont(&pr);
}

static void bench(void) {
    calibrate();
    plat_puts("#OVERHEAD "); plat_uint(overhead); plat_puts("\n");
    TIME(fill_poly(&pa), PQCLEAN_MLKEM512_CLEAN_ntt(pa.coeffs));               report("ntt_raw");
    TIME(fill_poly(&pa), PQCLEAN_MLKEM512_CLEAN_poly_ntt(&pa));                report("poly_ntt");
    TIME(fill_poly(&pa), PQCLEAN_MLKEM512_CLEAN_invntt(pa.coeffs));            report("invntt");
    TIME(fill_vecs(), PQCLEAN_MLKEM512_CLEAN_polyvec_basemul_acc_montgomery(&pr, &va, &vb));
    report("basemul_acc_k2");
    TIME(fill_vecs(), mul_k2_pipeline());                                      report("poly_mul_k2_full");
    TIME(kem_coins(r_), PQCLEAN_MLKEM512_CLEAN_crypto_kem_keypair_derand(pk, sk, coins));
    report("kem_keygen");
    TIME(kem_coins(200 + r_), PQCLEAN_MLKEM512_CLEAN_crypto_kem_enc_derand(ct, ss, pk, coins + 64));
    report("kem_encaps");
    TIME((void)0, PQCLEAN_MLKEM512_CLEAN_crypto_kem_dec(ss2, ct, sk));        report("kem_decaps");
}

/* ---- stack high-water mark: paint below the current SP, call, find the deepest overwritten word */
#define PAINT_WORDS 4096u                          /* 16 KB */
#define PAINT 0xA5C3E1F7u
static uint32_t *paint_lo, *paint_hi;

__attribute__((noinline)) static void paint(void) {
    uint32_t *sp;
    __asm__ volatile("mov %0, sp" : "=r"(sp));
    paint_hi = sp - 16;                            /* leave this frame alone */
    paint_lo = paint_hi - PAINT_WORDS;
    for (uint32_t *p = paint_lo; p < paint_hi; p++) *p = PAINT;
}

static unsigned used(void) {
    uint32_t *p = paint_lo;
    while (p < paint_hi && *p == PAINT) p++;
    return (unsigned)((paint_hi - p) * 4);
}

static void stack_report(const char *name, unsigned bytes) {
    plat_puts("STACK,"); plat_puts(name); plat_puts(","); plat_uint(bytes); plat_puts("\n");
}

__attribute__((noinline)) static void s_keygen(void) { PQCLEAN_MLKEM512_CLEAN_crypto_kem_keypair_derand(pk, sk, coins); }
__attribute__((noinline)) static void s_encaps(void) { PQCLEAN_MLKEM512_CLEAN_crypto_kem_enc_derand(ct, ss, pk, coins + 64); }
__attribute__((noinline)) static void s_decaps(void) { PQCLEAN_MLKEM512_CLEAN_crypto_kem_dec(ss2, ct, sk); }
__attribute__((noinline)) static void s_ntt(void) { PQCLEAN_MLKEM512_CLEAN_poly_ntt(&pa); }
__attribute__((noinline)) static void s_invntt(void) { PQCLEAN_MLKEM512_CLEAN_poly_invntt_tomont(&pa); }
__attribute__((noinline)) static void s_basemul(void) { PQCLEAN_MLKEM512_CLEAN_polyvec_basemul_acc_montgomery(&pr, &va, &vb); }

static void stacks(void) {
    kem_coins(7);
    paint(); s_keygen(); stack_report("kem_keygen", used());
    paint(); s_encaps(); stack_report("kem_encaps", used());
    paint(); s_decaps(); stack_report("kem_decaps", used());
    fill_poly(&pa); paint(); s_ntt(); stack_report("poly_ntt", used());
    paint(); s_invntt(); stack_report("invntt", used());
    fill_vecs(); paint(); s_basemul(); stack_report("basemul_acc_k2", used());
}

int main(void) {
    plat_wait_start();
    plat_puts("#BOARD NUCLEO-L4R5ZI STM32L4R5ZI Cortex-M4 SYSCLK=");
    plat_uint(plat_sysclk_hz());
    plat_puts(" Hz variant=" VARIANT "\n#FLASH_ACR 0x");
    uint32_t acr = plat_flash_acr();
    uint8_t a[4] = {(uint8_t)(acr >> 24), (uint8_t)(acr >> 16), (uint8_t)(acr >> 8), (uint8_t)acr};
    plat_hex(a, 4);
    plat_puts("\n#KAT\n");
    int r1 = kat_main();
    plat_puts("#POLY\n");
    unsigned r2 = poly_checks();
    plat_puts("#KEM\n");
    unsigned r3 = kem_checks();
    plat_puts("#BENCH\n");
    bench();
    plat_puts("#STACK\n");
    stacks();
    plat_puts((r1 | r2 | r3) ? "CHECK FAIL\n" : "CHECK PASS\n");
    return (r1 != 0) | ((r2 != 0) << 1) | ((r3 != 0) << 2);
}
