/*
 * DPSI-NTT v2 for ML-KEM-512 (FIPS 203) - C port for ARM Cortex-M4.
 * Drop-in replacement for PQClean ml-kem-512/clean/ntt.c (same symbols, same zetas).
 *
 * Parameters come from the DPSI rule (Dedekind psi, Eqs. 9-10 of the manuscript):
 *   o = 256, psi(o) = 384, phi = 17, 7 layers, 896 butterflies (= FIPS 203).
 *
 * Differences from the reference C code (all outputs congruent mod q; the KEM output is
 * byte-identical because every consumer ends in a Barrett reduction):
 *   I1  radix-4: two butterfly layers per pass (forward: 128|64, 32|16, 8|4, then 2;
 *       inverse: 2|4, 8|16, 32|64, then 128) - half the loads/stores of int16 memory.
 *   I6  word-size schedule for 16-bit storage / 32-bit products (DPSI bound analysis):
 *       forward: no sum reductions (|x| <= 8(q-1) = 26624 < 2^15)        [same as reference]
 *       inverse: Barrett only on the sums of layer 4 (128 per transform) instead of
 *                after every butterfly (896 in the reference). Input bound |x| <= q/2.
 *   I2  inverse scale merged into the last layer: sums * f, differences * zf with
 *       zf = fqmul(zeta_1, f) = 1397, saving 128 multiplications.
 * Bounds (|values| in the inverse, input |x| <= 1664):
 *   L1 3328, L2 6656, L3 13312, L4 26624 -> Barrett -> 3328, L5 6656, L6 13312, L7 26624.
 */
#include "ntt.h"
#include "params.h"
#include "reduce.h"
#include <stdint.h>

const int16_t PQCLEAN_MLKEM512_CLEAN_zetas[128] = {
    -1044,  -758,  -359, -1517,  1493,  1422,   287,   202,
    -171,   622,  1577,   182,   962, -1202, -1474,  1468,
    573, -1325,   264,   383,  -829,  1458, -1602,  -130,
    -681,  1017,   732,   608, -1542,   411,  -205, -1571,
    1223,   652,  -552,  1015, -1293,  1491,  -282, -1544,
    516,    -8,  -320,  -666, -1618, -1162,   126,  1469,
    -853,   -90,  -271,   830,   107, -1421,  -247,  -951,
    -398,   961, -1508,  -725,   448, -1065,   677, -1275,
    -1103,   430,   555,   843, -1251,   871,  1550,   105,
    422,   587,   177,  -235,  -291,  -460,  1574,  1653,
    -246,   778,  1159,  -147,  -777,  1483,  -602,  1119,
    -1590,   644,  -872,   349,   418,   329,  -156,   -75,
    817,  1097,   603,   610,  1322, -1285, -1465,   384,
    -1215,  -136,  1218, -1335,  -874,   220, -1187, -1659,
    -1185, -1530, -1278,   794, -1510,  -854,  -870,   478,
    -108,  -308,   996,   991,   958, -1460,  1522,  1628
};

#define ZETAS PQCLEAN_MLKEM512_CLEAN_zetas

static inline int16_t fqmul(int16_t a, int16_t b) {
    if (b == 0) { return 0; }
    return PQCLEAN_MLKEM512_CLEAN_montgomery_reduce((int32_t)a * b);
}

/* ---------------------------------------------------------------- forward NTT */
/* two layers (len = L and L/2) per pass; m = layer index of len L (len 128 -> m = 0) */
static inline void fwd_radix4(int16_t r[256], unsigned L, unsigned m) {
    unsigned s, j, b, h = L >> 1;
    for (b = 0, s = 0; s < 256; s += 2 * L, b++) {
        const int16_t z1 = ZETAS[(1u << m) + b];
        const int16_t z2 = ZETAS[(2u << m) + 2 * b];
        const int16_t z3 = ZETAS[(2u << m) + 2 * b + 1];
        for (j = s; j < s + h; j++) {
            int16_t a0 = r[j], a1 = r[j + h], a2 = r[j + L], a3 = r[j + L + h], t;
            t = fqmul(z1, a2); a2 = (int16_t)(a0 - t); a0 = (int16_t)(a0 + t);
            t = fqmul(z1, a3); a3 = (int16_t)(a1 - t); a1 = (int16_t)(a1 + t);
            t = fqmul(z2, a1); a1 = (int16_t)(a0 - t); a0 = (int16_t)(a0 + t);
            t = fqmul(z3, a3); a3 = (int16_t)(a2 - t); a2 = (int16_t)(a2 + t);
            r[j] = a0; r[j + h] = a1; r[j + L] = a2; r[j + L + h] = a3;
        }
    }
}

void PQCLEAN_MLKEM512_CLEAN_ntt(int16_t r[256]) {
    unsigned j, b;
    fwd_radix4(r, 128, 0);
    fwd_radix4(r, 32, 2);
    fwd_radix4(r, 8, 4);
    for (b = 0; b < 64; b++) {                  /* last layer, len = 2 */
        const int16_t z = ZETAS[64 + b];
        for (j = 4 * b; j < 4 * b + 2; j++) {
            int16_t t = fqmul(z, r[j + 2]);
            r[j + 2] = (int16_t)(r[j] - t);
            r[j] = (int16_t)(r[j] + t);
        }
    }
}

/* ---------------------------------------------------------------- inverse NTT */
/* two layers (len = L and 2L) per pass; m = log2(number of blocks of len L) */
static inline void inv_radix4(int16_t r[256], unsigned L, unsigned m, int reduce_sums) {
    unsigned s, j, b;
    for (b = 0, s = 0; s < 256; s += 4 * L, b++) {
        const int16_t zA = ZETAS[(2u << m) - 1 - 2 * b];
        const int16_t zB = ZETAS[(2u << m) - 2 - 2 * b];
        const int16_t zC = ZETAS[(1u << m) - 1 - b];
        for (j = s; j < s + L; j++) {
            int16_t a0 = r[j], a1 = r[j + L], a2 = r[j + 2 * L], a3 = r[j + 3 * L], t;
            t = a0; a0 = (int16_t)(t + a1); a1 = fqmul(zA, (int16_t)(a1 - t));
            t = a2; a2 = (int16_t)(t + a3); a3 = fqmul(zB, (int16_t)(a3 - t));
            t = a0; a0 = (int16_t)(t + a2); a2 = fqmul(zC, (int16_t)(a2 - t));
            t = a1; a1 = (int16_t)(t + a3); a3 = fqmul(zC, (int16_t)(a3 - t));
            if (reduce_sums) {                  /* DPSI layer-4 reduction (I6) */
                a0 = PQCLEAN_MLKEM512_CLEAN_barrett_reduce(a0);
                a1 = PQCLEAN_MLKEM512_CLEAN_barrett_reduce(a1);
            }
            r[j] = a0; r[j + L] = a1; r[j + 2 * L] = a2; r[j + 3 * L] = a3;
        }
    }
}

void PQCLEAN_MLKEM512_CLEAN_invntt(int16_t r[256]) {
    unsigned j;
    const int16_t f = 1441;                     /* mont^2 / 128 */
    const int16_t zf = 1397;                    /* fqmul(zetas[1], f): merged scale (I2) */
    inv_radix4(r, 2, 6, 0);                     /* layers 1-2 */
    inv_radix4(r, 8, 4, 1);                     /* layers 3-4, reduce layer-4 sums */
    inv_radix4(r, 32, 2, 0);                    /* layers 5-6 */
    for (j = 0; j < 128; j++) {                 /* layer 7 + scaling */
        int16_t t = r[j];
        r[j] = fqmul((int16_t)(t + r[j + 128]), f);
        r[j + 128] = fqmul(zf, (int16_t)(r[j + 128] - t));
    }
}

/* reference base multiplication (kept for the API; the KEM uses the fused version) */
void PQCLEAN_MLKEM512_CLEAN_basemul(int16_t r[2], const int16_t a[2], const int16_t b[2], int16_t zeta) {
    r[0]  = fqmul(a[1], b[1]);
    r[0]  = fqmul(r[0], zeta);
    r[0] += fqmul(a[0], b[0]);
    r[1]  = fqmul(a[0], b[1]);
    r[1] += fqmul(a[1], b[0]);
}

/*
 * I5 fused multiply-accumulate: r = sum_i a[i] o b[i] (NTT domain, times R^-1), with one
 * Montgomery reduction per output coefficient instead of one per partial product.
 * Requires per pair one operand |x| <= 4095 and the other |x| <= 26624 (lazy forward NTT).
 * Accumulator bound for k = 2: |acc| <= 4.4e8 < 2^31 - q*2^15; output |r| <= 8318, then
 * Barrett-reduced (same as reference).
 */
void PQCLEAN_MLKEM512_CLEAN_dpsi_basemul_acc(int16_t r[256], const int16_t *const a[], const int16_t *const b[],
        unsigned k) {
    unsigned i, p;
    for (i = 0; i < 64; i++) {
        const int16_t z = ZETAS[64 + i];
        for (p = 0; p < 2; p++) {
            const unsigned o = 4 * i + 2 * p;
            const int16_t zz = p ? (int16_t) - z : z;
            int32_t c0 = 0, c1 = 0;
            unsigned t;
            for (t = 0; t < k; t++) {
                const int16_t a0 = a[t][o], a1 = a[t][o + 1], b0 = b[t][o], b1 = b[t][o + 1];
                c0 += (int32_t)a0 * b0 + (int32_t)fqmul(a1, b1) * zz;
                c1 += (int32_t)a0 * b1 + (int32_t)a1 * b0;
            }
            r[o] = PQCLEAN_MLKEM512_CLEAN_barrett_reduce(PQCLEAN_MLKEM512_CLEAN_montgomery_reduce(c0));
            r[o + 1] = PQCLEAN_MLKEM512_CLEAN_barrett_reduce(PQCLEAN_MLKEM512_CLEAN_montgomery_reduce(c1));
        }
    }
}
