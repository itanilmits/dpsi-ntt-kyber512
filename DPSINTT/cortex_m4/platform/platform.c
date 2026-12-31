/* Minimal bare-metal platform for Cortex-M4 (QEMU mps2-an386; also loadable in Unicorn).
   Vector table, reset handler, semihosting console/exit, deterministic randombytes. */
#include <stddef.h>
#include <stdint.h>
#include "platform.h"
#include "fips202.h"

extern uint32_t __bss_start, __bss_end, _estack;
int main(void);

/* ------------------------------------------------------------------ semihosting */
static int semihost(int op, const void *arg) {
    register int r0 __asm__("r0") = op;
    register const void *r1 __asm__("r1") = arg;
    __asm__ volatile("bkpt 0xAB" : "+r"(r0) : "r"(r1) : "memory");
    return r0;
}

void plat_puts(const char *s) { semihost(0x04, s); }          /* SYS_WRITE0 */

void plat_exit(int code) {
    semihost(0x18, (const void *)(code == 0 ? 0x20026 : 0x20023));  /* SYS_EXIT */
    for (;;) { }
}

void plat_hex(const uint8_t *x, size_t n) {
    static const char d[] = "0123456789abcdef";
    char buf[129];
    size_t i, k = 0;
    for (i = 0; i < n; i++) {
        buf[k++] = d[x[i] >> 4];
        buf[k++] = d[x[i] & 15];
        if (k == 128) { buf[k] = 0; plat_puts(buf); k = 0; }
    }
    buf[k] = 0;
    plat_puts(buf);
}

void plat_uint(unsigned v) {
    char buf[12];
    int k = 11;
    buf[k] = 0;
    do { buf[--k] = (char)('0' + v % 10); v /= 10; } while (v);
    plat_puts(&buf[k]);
}

/* ------------------------------------------------------------------ randombytes */
/* Deterministic (SHAKE-256 counter) - for reproducible experiments only, NOT secure.
   The experiments use the derandomised FIPS 203 API; this only satisfies the linker. */
static uint32_t rb_ctr;
int PQCLEAN_randombytes(uint8_t *out, size_t n) {
    uint8_t seed[12] = {'D', 'P', 'S', 'I', 'N', 'T', 'T', '-', 0, 0, 0, 0};
    seed[8] = (uint8_t)rb_ctr; seed[9] = (uint8_t)(rb_ctr >> 8);
    seed[10] = (uint8_t)(rb_ctr >> 16); seed[11] = (uint8_t)(rb_ctr >> 24);
    rb_ctr++;
    shake256(out, n, seed, sizeof seed);
    return 0;
}

/* ------------------------------------------------------------------ startup */
void Reset_Handler(void) {
    uint32_t *p;
    for (p = &__bss_start; p < &__bss_end; p++) { *p = 0; }
    plat_exit(main());
}

static void Fault_Handler(void) {
    plat_puts("FAULT\n");
    plat_exit(1);
}

__attribute__((section(".vectors"), used))
static void (*const vectors[16])(void) = {
    (void (*)(void))(&_estack), Reset_Handler, Fault_Handler, Fault_Handler,
    Fault_Handler, Fault_Handler, Fault_Handler, 0, 0, 0, 0,
    Fault_Handler, Fault_Handler, 0, Fault_Handler, Fault_Handler
};
