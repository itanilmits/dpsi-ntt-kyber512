/* Negative / positive controls for the constant-time checker: each leak_* function MUST be reported,
   each ok_* function must pass. Compiled with the same compiler and flags as the firmware. */
#include <stdint.h>

static const uint8_t table[256] = {1, 2, 3, 4, 5};

__attribute__((noinline)) int16_t slow_sub(int16_t a) { return (int16_t)(a - 3329); }

/* secret-dependent branch (final subtraction done in a function, so it cannot be if-converted) */
int16_t leak_branch(int16_t a) {
    if (a >= 3329) a = slow_sub(a);
    return a;
}

/* secret-predicated store: executed store 2 cycles, skipped store 1 cycle */
void leak_pred_store(int16_t a, volatile int16_t *p) {
    if (a < 0) *p = 1;
}

/* the same final subtraction written in C with an if: GCC 16.2 -O3 turns it into an IT-predicated MOV, GCC 13.2 into a branch
   (cmp; it gt; movgt), which takes one cycle whether or not the condition holds -> constant time in the binary */
int16_t ok_it_select(int16_t a) {
    if (a >= 3329) a -= 3329;
    return a;
}

/* secret-dependent table index (cache / flash-accelerator timing) */
uint8_t leak_table(uint8_t s) { return table[s]; }

/* secret operand of UDIV: 2-12 cycles on Cortex-M4 depending on the operands */
uint32_t leak_div(uint32_t a, uint32_t b) { return a / (b | 1u); }

/* secret-dependent loop count */
uint32_t leak_loop(uint32_t a) {
    uint32_t r = 0;
    for (uint32_t i = 0; i < (a & 15u); i++) r += i * a;
    return r;
}

/* constant-time versions of the same operations */
int16_t ok_csub(int16_t a) {
    a -= 3329;
    a += (a >> 15) & 3329;
    return a;
}

uint8_t ok_scan(uint8_t s) {
    uint8_t r = 0;
    for (unsigned i = 0; i < 256; i++) {
        uint32_t m = (uint32_t)((((uint32_t)(i ^ s)) - 1u) >> 31);   /* 1 if i == s */
        r |= (uint8_t)(table[i] & (0u - m));
    }
    return r;
}

/* secret-predicated load */
uint32_t leak_pred_load(int32_t a, volatile uint32_t *p) {
    uint32_t r = 7;
    if (a < 0) r = *p;
    return r;
}
/* secret-dependent indirect call */
__attribute__((noinline)) uint32_t f0(uint32_t x) { return x + 1; }
__attribute__((noinline)) uint32_t f1(uint32_t x) { return x * 3; }
static uint32_t (*const ft[2])(uint32_t) = {f0, f1};
uint32_t leak_call(uint32_t a) { return ft[a & 1](a) + 1; }
