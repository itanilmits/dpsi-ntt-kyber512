#ifndef DPSINTT_PLATFORM_H
#define DPSINTT_PLATFORM_H
#include <stddef.h>
#include <stdint.h>

void plat_puts(const char *s);
void plat_hex(const uint8_t *x, size_t n);
void plat_uint(unsigned v);
void plat_exit(int code);

#endif
