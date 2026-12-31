#include <stdint.h>
#include <stddef.h>
static uint64_t s=88172645463325252ull;void seedr(uint64_t x){s=x*0x9E3779B97F4A7C15ull+1;}
int PQCLEAN_randombytes(uint8_t*o,size_t n){while(n--){s^=s<<13;s^=s>>7;s^=s<<17;*o++=s>>24;}return 0;}
