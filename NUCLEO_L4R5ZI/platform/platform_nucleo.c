/* Bare-metal platform for NUCLEO-L4R5ZI (STM32L4R5ZI, ARM Cortex-M4F, run without FPU).
   Same API as DPSINTT/cortex_m4/platform/platform.h (plat_puts/hex/uint/exit), so the
   QEMU-tested sources build unchanged. Differences from the QEMU platform:
     - console = LPUART1 on PG7 (TX) / PG8 (RX) = ST-LINK virtual COM port, 115200 8N1
       (PG7/PG8 are on the VDDIO2 rail, which must be enabled first: PWR_CR2.IOSV)
     - SYSCLK = HSI16 (16 MHz) -> 0 flash wait states in voltage range 1 (<= 20 MHz), so the
       cycle counts are not inflated by flash latency (same assumption as the emulator model)
     - cycle counter = DWT_CYCCNT
     - LEDs: LD1 green PC7 (PASS), LD2 blue PB7 (running), LD3 red PB14 (FAIL / fault)
   No HAL / CubeMX code is used: the registers are written directly (RM0432). */
#include <stddef.h>
#include <stdint.h>
#include "platform.h"
#include "fips202.h"

#define REG(a) (*(volatile uint32_t *)(a))
/* RCC (0x40021000) */
#define RCC_CR       REG(0x40021000)
#define RCC_CFGR     REG(0x40021008)
#define RCC_AHB2ENR  REG(0x4002104C)
#define RCC_APB1ENR1 REG(0x40021058)
#define RCC_APB1ENR2 REG(0x4002105C)
/* PWR, FLASH */
#define PWR_CR2      REG(0x40007004)
#define FLASH_ACR    REG(0x40022000)
/* GPIO */
#define GPIOB 0x48000400u
#define GPIOC 0x48000800u
#define GPIOG 0x48001800u
#define MODER(g)   REG((g) + 0x00)
#define OSPEEDR(g) REG((g) + 0x08)
#define AFRL(g)    REG((g) + 0x20)
#define AFRH(g)    REG((g) + 0x24)
#define BSRR(g)    REG((g) + 0x18)
/* LPUART1 (0x40008000) */
#define LPUART_CR1 REG(0x40008000)
#define LPUART_BRR REG(0x4000800C)
#define LPUART_ISR REG(0x4000801C)
#define LPUART_ICR REG(0x40008020)
#define LPUART_ICR_ORE() (LPUART_ICR = 1u << 3)      /* ORECF */
#define LPUART_RDR REG(0x40008024)
#define LPUART_TDR REG(0x40008028)
/* Core debug / DWT */
#define DEMCR      REG(0xE000EDFC)
#define DWT_CTRL   REG(0xE0001000)
#define DWT_CYCCNT REG(0xE0001004)
#define DWT_LAR    REG(0xE0001FB0)
#define SCB_CFSR   REG(0xE000ED28)
#define SCB_HFSR   REG(0xE000ED2C)
#define SCB_BFAR   REG(0xE000ED38)

/* Optional -DCLOCK_120MHZ: PLL from HSI16 (M=1, N=15, R=2) = 120 MHz, voltage range 1 boost,
   5 flash wait states with ART prefetch + instruction/data cache (RM0432 3.3.3 / 5.1.8), i.e.
   the deployment clock of the part. LPUART1 is then clocked from HSI16, so the baud rate and
   the host side are unchanged. Default (no flag): HSI16, 0 wait states. */
#ifdef CLOCK_120MHZ
#define SYSCLK_HZ 120000000u
#else
#define SYSCLK_HZ 16000000u
#endif
#define UART_CLK_HZ 16000000u
#define BAUD 115200u
#define RCC_PLLCFGR  REG(0x4002100C)
#define RCC_CCIPR    REG(0x40021088)
#define PWR_CR5      REG(0x40007080)

extern uint32_t __data_start, __data_end, __data_load, __bss_start, __bss_end, _estack;
int main(void);

static void gpio_mode(uint32_t g, unsigned pin, unsigned mode) {
    MODER(g) = (MODER(g) & ~(3u << (2 * pin))) | (mode << (2 * pin));
}

void plat_led(unsigned green, unsigned blue, unsigned red) {
    BSRR(GPIOC) = green ? (1u << 7) : (1u << (7 + 16));
    BSRR(GPIOB) = (blue ? (1u << 7) : (1u << (7 + 16))) | (red ? (1u << 14) : (1u << (14 + 16)));
}

static void clock_init(void) {
    RCC_CR |= 1u << 8;                                  /* HSION */
    while (!(RCC_CR & (1u << 10))) { }                  /* HSIRDY */
    RCC_CFGR = (RCC_CFGR & ~3u) | 1u;                   /* SW = HSI16 */
    while (((RCC_CFGR >> 2) & 3u) != 1u) { }            /* SWS = HSI16 */
#ifdef CLOCK_120MHZ
    RCC_APB1ENR1 |= 1u << 28;                           /* PWREN */
    (void)RCC_APB1ENR1;
    FLASH_ACR = (FLASH_ACR & ~0xFu) | 5u | (1u << 8) | (1u << 9) | (1u << 10);  /* 5 WS, PRFTEN, ICEN, DCEN */
    while ((FLASH_ACR & 0xFu) != 5u) { }
    RCC_CFGR = (RCC_CFGR & ~(0xFu << 4)) | (8u << 4);   /* HPRE = /2 during the boost transition */
    PWR_CR5 &= ~(1u << 8);                              /* R1MODE = 0: range 1 boost (> 80 MHz) */
    RCC_PLLCFGR = 2u | (0u << 4) | (15u << 8) | (1u << 24);   /* src HSI16, M=1, N=15, R=2, PLLREN */
    RCC_CR |= 1u << 24;                                 /* PLLON */
    while (!(RCC_CR & (1u << 25))) { }                  /* PLLRDY */
    RCC_CFGR = (RCC_CFGR & ~3u) | 3u;                   /* SW = PLL */
    while (((RCC_CFGR >> 2) & 3u) != 3u) { }
    for (volatile unsigned i = 0; i < 200; i++) { }     /* >= 1 us at HCLK 60 MHz */
    RCC_CFGR &= ~(0xFu << 4);                           /* HPRE = /1 -> HCLK 120 MHz */
#endif
}

uint32_t plat_sysclk_hz(void) { return SYSCLK_HZ; }

static void uart_init(void) {
    RCC_APB1ENR1 |= 1u << 28;                           /* PWREN */
    (void)RCC_APB1ENR1;
    PWR_CR2 |= 1u << 9;                                 /* IOSV: VDDIO2 valid (port G) */
    RCC_AHB2ENR |= (1u << 1) | (1u << 2) | (1u << 6);   /* GPIOB, GPIOC, GPIOG */
    (void)RCC_AHB2ENR;
    gpio_mode(GPIOG, 7, 2); gpio_mode(GPIOG, 8, 2);      /* alternate function */
    AFRL(GPIOG) = (AFRL(GPIOG) & ~(0xFu << 28)) | (8u << 28);   /* PG7 AF8 = LPUART1_TX */
    AFRH(GPIOG) = (AFRH(GPIOG) & ~0xFu) | 8u;                    /* PG8 AF8 = LPUART1_RX */
    OSPEEDR(GPIOG) |= (2u << 14) | (2u << 16);
    gpio_mode(GPIOC, 7, 1); gpio_mode(GPIOB, 7, 1); gpio_mode(GPIOB, 14, 1);   /* LEDs */
    RCC_CCIPR = (RCC_CCIPR & ~(3u << 10)) | (2u << 10); /* LPUART1SEL = HSI16 (16 MHz in both configs) */
    RCC_APB1ENR2 |= 1u << 0;                            /* LPUART1EN */
    (void)RCC_APB1ENR2;
    LPUART_CR1 = 0;
    LPUART_BRR = (uint32_t)((256ull * UART_CLK_HZ + BAUD / 2) / BAUD);
    LPUART_CR1 = (1u << 3) | (1u << 2) | 1u;            /* TE, RE, UE */
}

static void cycles_init(void) {
    DEMCR |= 1u << 24;                                  /* TRCENA */
    DWT_LAR = 0xC5ACCE55u;
    DWT_CYCCNT = 0;
    DWT_CTRL |= 1u;                                     /* CYCCNTENA */
}

/* ---- hardware TRNG (RM0432 RNG): kernel clock HSI48 (RCC_CCIPR.CLK48SEL = 00, reset value) */
#define RCC_CRRCR REG(0x40021098)
#define RNG_CR    REG(0x50060800)
#define RNG_SR    REG(0x50060804)
#define RNG_DR    REG(0x50060808)
static unsigned trng_errors;

void plat_trng_init(void) {
    RCC_CRRCR |= 1u;                                    /* HSI48ON */
    while (!(RCC_CRRCR & 2u)) { }                       /* HSI48RDY */
    RCC_AHB2ENR |= 1u << 18;                            /* RNGEN (clock) */
    (void)RCC_AHB2ENR;
    RNG_CR = 1u << 2;                                   /* RNGEN, clock-error detection on */
}

uint32_t plat_trng_word(void) {
    for (;;) {
        uint32_t sr = RNG_SR;
        if (sr & 0x66u) {                               /* SECS/SEIS/CECS/CEIS: seed or clock error */
            trng_errors++;
            RNG_SR = 0;                                 /* clear SEIS/CEIS */
            RNG_CR = 0; RNG_CR = 1u << 2;               /* restart the generator */
            continue;
        }
        if (sr & 1u) return RNG_DR;                     /* DRDY */
    }
}

unsigned plat_trng_errors(void) { return trng_errors; }

uint32_t plat_cycles(void) { return DWT_CYCCNT; }
uint32_t plat_flash_acr(void) { return FLASH_ACR; }

static void putc_(char c) {
    while (!(LPUART_ISR & (1u << 7))) { }               /* TXE */
    LPUART_TDR = (uint8_t)c;
}

void plat_puts(const char *s) {
    while (*s) {
        if (*s == '\n') putc_('\r');
        putc_(*s++);
    }
}

/* Announce READY until the host sends any byte, so no output is lost while the host opens
   the port after flashing. */
void plat_wait_start(void) {
    for (;;) {
        plat_puts("READY\n");
        for (uint32_t t0 = DWT_CYCCNT; DWT_CYCCNT - t0 < SYSCLK_HZ / 2;) {
            if (LPUART_ISR & (1u << 5)) { (void)LPUART_RDR; return; }     /* RXNE */
            if (LPUART_ISR & (1u << 3)) LPUART_ICR_ORE();                  /* overrun */
        }
    }
}

/* blocking receive; an overrun (byte lost while busy) is counted */
static unsigned uart_overruns;
int plat_getc(void) {
    for (;;) {
        uint32_t isr = LPUART_ISR;
        if (isr & (1u << 3)) { uart_overruns++; LPUART_ICR_ORE(); }
        if (isr & (1u << 5)) return (int)(LPUART_RDR & 0xFFu);
    }
}
unsigned plat_uart_overruns(void) { return uart_overruns; }
/* non-blocking: 1 if a received byte is waiting (it is not consumed) */
int plat_rx_ready(void) {
    if (LPUART_ISR & (1u << 3)) LPUART_ICR_ORE();
    return (LPUART_ISR & (1u << 5)) != 0;
}

void plat_hex(const uint8_t *x, size_t n) {
    static const char d[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) { putc_(d[x[i] >> 4]); putc_(d[x[i] & 15]); }
}

void plat_uint(unsigned v) {
    char buf[12];
    int k = 11;
    buf[k] = 0;
    do { buf[--k] = (char)('0' + v % 10); v /= 10; } while (v);
    plat_puts(&buf[k]);
}

void plat_exit(int code) {
    plat_led(code == 0, 0, code != 0);
    plat_puts("#EXIT ");
    plat_uint((unsigned)code);
    plat_puts("\n");
    while (!(LPUART_ISR & (1u << 6))) { }               /* TC: last byte sent */
    for (;;) { __asm__ volatile("wfi"); }
}

/* Deterministic randombytes (SHAKE-256 counter), identical to the QEMU platform: only for
   reproducible experiments, NOT secure. */
static uint32_t rb_ctr;
int PQCLEAN_randombytes(uint8_t *out, size_t n) {
    uint8_t seed[12] = {'D', 'P', 'S', 'I', 'N', 'T', 'T', '-', 0, 0, 0, 0};
    seed[8] = (uint8_t)rb_ctr; seed[9] = (uint8_t)(rb_ctr >> 8);
    seed[10] = (uint8_t)(rb_ctr >> 16); seed[11] = (uint8_t)(rb_ctr >> 24);
    rb_ctr++;
    shake256(out, n, seed, sizeof seed);
    return 0;
}

void Reset_Handler(void) {
    uint32_t *s, *d;
    for (s = &__data_load, d = &__data_start; d < &__data_end;) { *d++ = *s++; }
    for (d = &__bss_start; d < &__bss_end;) { *d++ = 0; }
    clock_init();
    uart_init();
    cycles_init();
    plat_led(0, 1, 0);
    plat_exit(main());
}

static void Fault_Handler(void) {
    plat_led(0, 0, 1);
    plat_puts("\nFAULT CFSR=");
    uint32_t v[3] = {SCB_CFSR, SCB_HFSR, SCB_BFAR};
    for (int i = 0; i < 3; i++) {
        uint8_t b[4] = {(uint8_t)(v[i] >> 24), (uint8_t)(v[i] >> 16), (uint8_t)(v[i] >> 8), (uint8_t)v[i]};
        plat_hex(b, 4);
        plat_puts(i == 0 ? " HFSR=" : i == 1 ? " BFAR=" : "\n");
    }
    plat_exit(99);
}

__attribute__((section(".vectors"), used))
static void (*const vectors[16])(void) = {
    (void (*)(void))(&_estack), Reset_Handler, Fault_Handler, Fault_Handler,
    Fault_Handler, Fault_Handler, Fault_Handler, 0, 0, 0, 0,
    Fault_Handler, Fault_Handler, 0, Fault_Handler, Fault_Handler
};
