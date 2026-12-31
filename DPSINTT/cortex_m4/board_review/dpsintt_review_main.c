/* Extra measurements for the TCSST major revision (NUCLEO-L4R5ZI). Same crypto sources as dpsintt_board_main.c.
     #STAT   S,<name>,<n>,<min>,<p50>,<p95>,<p99>,<max>,<base>,<sum hex>,<sumsq hex>   sums of (cycles - base)
     #CT     T,<name>,<class>,<n>,<min>,<max>,<base>,<sum hex>,<sumsq hex>             fixed (0) vs random (1) secrets, random order
             H,<name>,<class>,<cycles>,<count>                                         every cycle count that occurred (first 8)
             Both classes run exactly the same code before the timer starts: fresh random data are always made, then a masked copy
             without branches takes either the fixed or the fresh data. Results are stored and evaluated after the last run.
   -DCTONLY: only the #CT part.
   -DENERGY: endless loop of one operation at a time for a current meter on JP5 (IDD); the host selects it with a key. */
#include <stdint.h>
#include <string.h>
#include "platform.h"
#include "kem.h"
#include "params.h"
#include "poly.h"
#include "polyvec.h"
#include "ntt.h"
#include "fips202.h"
#define Q 3329
#ifndef NSTAT
#define NSTAT 1000
#endif
#ifndef NCTF
#define NCTF 10000                     /* NTT functions, both classes together */
#endif
#ifndef NCTK
#define NCTK 4000                      /* encapsulation / decapsulation */
#endif
#define F(x) PQCLEAN_MLKEM512_CLEAN_##x
static __attribute__((aligned(4))) polyvec va, vb, fa, fb, na, nb;
static __attribute__((aligned(4))) poly pr;
static __attribute__((aligned(4))) uint8_t pk[800], sk[1632], ct[768], ss[32], ss2[32], coins[96], skf[1632], skr[1632], skn[1632], mf[32], mn_[32], msg[32];
static uint32_t cyc[NSTAT], overhead, st = 0x2B7E1516u;
static unsigned bad;

static uint32_t xs(void) { st ^= st << 13; st ^= st >> 17; st ^= st << 5; return st; }
static void rnd(uint8_t *p, unsigned n) { while (n--) *p++ = (uint8_t)(xs() >> 11); }
static void fill(poly *p, int b) { for (unsigned i = 0; i < 256; i++) p->coeffs[i] = (int16_t)((int32_t)(xs() % (2u * (unsigned)b + 1)) - b); }
static void fillv(polyvec *v, int b) { fill(&v->vec[0], b); fill(&v->vec[1], b); }
static void hex64(uint64_t v) { uint8_t b[8]; for (int i = 0; i < 8; i++) b[i] = (uint8_t)(v >> (56 - 8 * i)); plat_hex(b, 8); }
static void u(unsigned v) { plat_puts(","); plat_uint(v); }

static void calibrate(void) {
    overhead = 0xFFFFFFFFu;
    for (unsigned r = 0; r < 64; r++) {
        uint32_t t0 = plat_cycles(); __asm__ volatile("" ::: "memory"); uint32_t t1 = plat_cycles();
        if (t1 - t0 < overhead) overhead = t1 - t0;
    }
}
#define ONE(out, CALL) do { uint32_t t0_ = plat_cycles(); CALL; uint32_t t1_ = plat_cycles(); (out) = t1_ - t0_ - overhead; } while (0)

static void stat(const char *name, unsigned n) {
    for (unsigned gap = n / 2; gap; gap /= 2)
        for (unsigned i = gap; i < n; i++) { uint32_t v = cyc[i]; unsigned j = i; for (; j >= gap && cyc[j - gap] > v; j -= gap) cyc[j] = cyc[j - gap]; cyc[j] = v; }
    uint64_t s = 0, q = 0;
    for (unsigned i = 0; i < n; i++) { uint64_t d = cyc[i] - cyc[0]; s += d; q += d * d; }
    plat_puts("S,"); plat_puts(name); u(n); u(cyc[0]); u(cyc[n / 2]); u(cyc[n * 95 / 100]); u(cyc[n * 99 / 100]); u(cyc[n - 1]); u(cyc[0]);
    plat_puts(","); hex64(s); plat_puts(","); hex64(q); plat_puts("\n");
}
#define STAT(name, n, SETUP, CALL) do { for (unsigned r_ = 0; r_ < (n); r_++) { SETUP; ONE(cyc[r_], CALL); } stat(name, n); } while (0)

typedef struct { uint32_t n, base, mn, mx; int64_t s; uint64_t q; } acc;
static void add(acc *a, uint32_t c) {
    if (!a->n) { a->base = a->mn = a->mx = c; }
    int64_t d = (int64_t)c - a->base; a->n++; a->s += d; a->q += (uint64_t)(d * d);
    if (c < a->mn) a->mn = c;
    if (c > a->mx) a->mx = c;
}
static void ctrep(const char *name, const acc a[2]) {
    for (unsigned k = 0; k < 2; k++) {
        plat_puts("T,"); plat_puts(name); u(k); u(a[k].n); u(a[k].mn); u(a[k].mx); u(a[k].base);
        plat_puts(","); hex64((uint64_t)a[k].s); plat_puts(","); hex64(a[k].q); plat_puts("\n");
    }
}
static uint32_t ctc[NCTF]; static uint8_t ctk[NCTF];
/* dst = m ? r : f, word by word, for m = 0 or 0xFFFFFFFF; both sources are always read */
static __attribute__((noinline)) void pick(void *dst, const void *f, const void *r, unsigned bytes, uint32_t m) {
    volatile uint32_t *d = dst; const volatile uint32_t *a = f, *b = r;
    for (unsigned i = 0; i < bytes / 4; i++) d[i] = (a[i] & ~m) | (b[i] & m);
}
static void hist(const char *name, unsigned n) {
    for (unsigned k = 0; k < 2; k++) {
        uint32_t v[8], c[8]; unsigned nv = 0;
        for (unsigned i = 0; i < n; i++) if (ctk[i] == k) {
            unsigned j = 0; while (j < nv && v[j] != ctc[i]) j++;
            if (j < nv) c[j]++; else if (nv < 8) { v[nv] = ctc[i]; c[nv++] = 1; }
        }
        for (unsigned j = 0; j < nv; j++) { plat_puts("H,"); plat_puts(name); u(k); u(v[j]); u(c[j]); plat_puts("\n"); }
    }
}
#define WARM 4u                        /* first runs fill the flash caches and are not counted */
#define CT(name, n, FRESH, PICK, CALL) do { for (unsigned r_ = 0; r_ < (n) + WARM; r_++) { \
        FRESH; uint32_t k_ = (xs() >> 9) & 1u, m_ = 0u - k_; PICK; uint32_t c_; ONE(c_, CALL); \
        unsigned w_ = r_ < WARM ? 0 : r_ - WARM; ctc[w_] = c_; ctk[w_] = (uint8_t)k_; } \
    acc a_[2]; memset(a_, 0, sizeof a_); for (unsigned r_ = 0; r_ < (n); r_++) add(&a_[ctk[r_]], ctc[r_]); \
    ctrep(name, a_); hist(name, n); } while (0)

/* random secret key for the same public key and ciphertext: fresh s (12-bit packed) and z */
static void rand_sk(uint8_t *skr) {
    for (unsigned i = 0; i < 256; i++) { unsigned a = xs() % Q, b = xs() % Q; skr[3 * i] = (uint8_t)a; skr[3 * i + 1] = (uint8_t)((a >> 8) | (b << 4)); skr[3 * i + 2] = (uint8_t)(b >> 4); }
    rnd(skr + 1600, 32);
}
static void keys(void) { rnd(coins, 96); F(crypto_kem_keypair_derand)(pk, sk, coins); }

#ifdef ENERGY
/* keys: i busy loop (CPU running, no crypto), n poly_ntt, v invntt, b basemul_acc_k2, k keygen, e encaps, d decaps,
   x keygen+encaps+decaps.  The chosen operation repeats until the host sends any byte (or 60 s pass); nothing is
   printed and all LEDs are off meanwhile.  n and v start every run from the same input (512-byte LDM/STM copy,
   printed as #COPY and subtracted by the host), so the data stay in the range the functions require. */
/* 512-byte copy with LDM/STM, 8 words per step; its cycles are printed (#COPY) and subtracted by the host */
static __attribute__((noinline)) void copy512(void *d, const void *s) {
    __asm__ volatile("mov r12, #16\n1:\n ldmia %1!, {r2-r9}\n stmia %0!, {r2-r9}\n subs r12, r12, #1\n bne 1b"
                     : "+r"(d), "+r"(s) : : "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r12", "memory", "cc");
}
int main(void) {
    plat_wait_start();
    plat_led(0, 0, 0);
    {
        uint32_t best = 0xFFFFFFFFu;
        for (unsigned r = 0; r < 64; r++) { uint32_t t0 = plat_cycles(); copy512(&pr, &fa.vec[0]); uint32_t t1 = plat_cycles(); if (t1 - t0 < best) best = t1 - t0; }
        plat_puts("#COPY,"); plat_uint(best); plat_puts("\n");
    }
    keys(); F(crypto_kem_enc_derand)(ct, ss, pk, coins + 64); fillv(&va, Q - 1); fillv(&vb, Q - 1);
    fill(&fa.vec[0], Q - 1); fill(&fa.vec[1], Q / 2);
    plat_puts("#ENERGY variant=" VARIANT " SYSCLK="); plat_uint(plat_sysclk_hz()); plat_puts("\n");
    for (;;) {
        plat_puts("#SELECT\n");
        int c;
        do c = plat_getc(); while (!strchr("qinvbkedx", c) || !c);
        if (c == 'q') break;
        uint32_t n = 0; uint64_t tot = 0, lim = 60ull * plat_sysclk_hz();
        uint32_t t = plat_cycles();
        while (tot < lim && !plat_rx_ready()) {
            if (c == 'k') F(crypto_kem_keypair_derand)(pk, sk, coins);
            else if (c == 'e') F(crypto_kem_enc_derand)(ct, ss, pk, coins + 64);
            else if (c == 'd') F(crypto_kem_dec)(ss2, ct, sk);
            else if (c == 'x') { F(crypto_kem_keypair_derand)(pk, sk, coins); F(crypto_kem_enc_derand)(ct, ss, pk, coins + 64); F(crypto_kem_dec)(ss2, ct, sk); }
            else if (c == 'n') { copy512(&pr, &fa.vec[0]); F(poly_ntt)(&pr); }
            else if (c == 'v') { copy512(&pr, &fa.vec[1]); F(invntt)(pr.coeffs); }
            else if (c == 'b') F(polyvec_basemul_acc_montgomery)(&pr, &va, &vb);
            else for (volatile unsigned i = 0; i < 20000; i++) { }
            uint32_t v = plat_cycles(); tot += (uint32_t)(v - t); t = v; n++;
        }
        if (plat_rx_ready()) (void)plat_getc();          /* the stop byte */
        plat_puts("E,"); plat_uint((unsigned)c); u(n); plat_puts(","); hex64(tot); plat_puts("\n");
    }
    return 0;
}
#else
int main(void) {
    plat_wait_start();
    plat_puts("#REVIEW variant=" VARIANT " SYSCLK="); plat_uint(plat_sysclk_hz()); plat_puts("\n");
    calibrate(); keys(); F(crypto_kem_enc_derand)(ct, ss, pk, coins + 64);
#ifndef CTONLY
    plat_puts("#STAT\n");
    STAT("poly_ntt", NSTAT, fill(&pr, Q - 1), F(poly_ntt)(&pr));
    STAT("invntt", NSTAT, fill(&pr, Q / 2), F(invntt)(pr.coeffs));
    STAT("basemul_acc_k2", NSTAT, (fillv(&va, Q - 1), fillv(&vb, Q - 1)), F(polyvec_basemul_acc_montgomery)(&pr, &va, &vb));
    STAT("kem_keygen", NSTAT, rnd(coins, 96), F(crypto_kem_keypair_derand)(pk, sk, coins));
    /* a fresh key pair for every run, so the public matrix changes as in real use */
    STAT("kem_encaps", NSTAT, keys(), F(crypto_kem_enc_derand)(ct, ss, pk, coins + 64));
    STAT("kem_decaps", NSTAT, (keys(), F(crypto_kem_enc_derand)(ct, ss, pk, coins + 64)), F(crypto_kem_dec)(ss2, ct, sk));
    bad += memcmp(ss, ss2, 32) != 0;
#endif
    plat_puts("#CT\n");
    fillv(&fa, Q - 1); fillv(&fb, Q - 1);
    CT("poly_ntt", NCTF, fill(&na.vec[0], Q - 1), pick(&pr, &fa.vec[0], &na.vec[0], sizeof pr, m_), F(poly_ntt)(&pr));
    for (unsigned i = 0; i < 256; i++) fa.vec[1].coeffs[i] /= 2;
    CT("invntt", NCTF, fill(&na.vec[1], Q / 2), pick(&pr, &fa.vec[1], &na.vec[1], sizeof pr, m_), F(invntt)(pr.coeffs));
    CT("basemul_acc_k2", NCTF, (fillv(&na, Q - 1), fillv(&nb, Q - 1)), (pick(&va, &fa, &na, sizeof va, m_), pick(&vb, &fb, &nb, sizeof vb, m_)), F(polyvec_basemul_acc_montgomery)(&pr, &va, &vb));
    keys(); rnd(mf, 32);
    CT("kem_encaps_message", NCTK, rnd(mn_, 32), pick(msg, mf, mn_, 32, m_), F(crypto_kem_enc_derand)(ct, ss, pk, msg));
    F(crypto_kem_enc_derand)(ct, ss, pk, mf); memcpy(skf, sk, sizeof skf); memcpy(skn, sk, sizeof skn);
    CT("kem_decaps_secret_key", NCTK, rand_sk(skn), pick(skr, skf, skn, sizeof skr, m_), F(crypto_kem_dec)(ss2, ct, skr));
    F(crypto_kem_dec)(ss2, ct, sk); bad += memcmp(ss, ss2, 32) != 0;
    plat_puts(bad ? "CHECK FAIL\n" : "CHECK PASS\n");
    return bad != 0;
}
#endif
