#ifndef NUCLEO_PLATFORM_H
#define NUCLEO_PLATFORM_H
/* Same API as DPSINTT/cortex_m4/platform/platform.h, plus board-only functions. */
#include <stddef.h>
#include <stdint.h>

void plat_puts(const char *s);
void plat_hex(const uint8_t *x, size_t n);
void plat_uint(unsigned v);
void plat_exit(int code);

uint32_t plat_cycles(void);          /* DWT_CYCCNT */
uint32_t plat_flash_acr(void);       /* FLASH_ACR (wait states, caches) */
uint32_t plat_sysclk_hz(void);       /* 16 MHz (default) or 120 MHz (-DCLOCK_120MHZ) */
void plat_led(unsigned green, unsigned blue, unsigned red);
void plat_wait_start(void);          /* print READY until the host sends a byte */
void plat_trng_init(void);           /* hardware RNG, HSI48 kernel clock */
uint32_t plat_trng_word(void);       /* one 32-bit TRNG word (waits for DRDY, restarts on error) */
unsigned plat_trng_errors(void);
int plat_getc(void);                 /* blocking UART receive */
unsigned plat_uart_overruns(void);
int plat_rx_ready(void);             /* 1 if a received byte is waiting (not consumed) */

#endif
