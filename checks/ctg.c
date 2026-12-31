/* TIMECOP-style check: secrets are marked undefined, valgrind reports any branch or address that depends on them */
#include <stdint.h>
#include <string.h>
#include <stdio.h>
#include <valgrind/memcheck.h>
#include "kem.h"
#define PO(p,n) VALGRIND_MAKE_MEM_UNDEFINED(p,n)
#define DE(p,n) VALGRIND_MAKE_MEM_DEFINED(p,n)
void PQCLEAN_MLKEM512_CLEAN_ntt(int16_t*);void PQCLEAN_MLKEM512_CLEAN_invntt(int16_t*);
static unsigned e(const char*n,unsigned a){unsigned b=VALGRIND_COUNT_ERRORS;printf("%-28s %u secret-dependent branches/addresses\n",n,b-a);return b;}
int main(void){uint8_t r[64],m[32],pk[800],sk[1632],ct[768],s1[32],s2[32];for(int i=0;i<64;i++)r[i]=i*7+1;for(int i=0;i<32;i++)m[i]=i*5+3;
 unsigned a=VALGRIND_COUNT_ERRORS;int16_t p[256];for(int i=0;i<256;i++)p[i]=i%1664;PO(p,512);PQCLEAN_MLKEM512_CLEAN_ntt(p);a=e("forward NTT",a);for(int i=0;i<256;i++)p[i]=i;PO(p,512);PQCLEAN_MLKEM512_CLEAN_invntt(p);a=e("inverse NTT",a);
 PQCLEAN_MLKEM512_CLEAN_crypto_kem_keypair_derand(pk,sk,r);PO(m,32);PQCLEAN_MLKEM512_CLEAN_crypto_kem_enc_derand(ct,s1,pk,m);DE(ct,768);a=e("encapsulation (message)",a);
 PO(sk,768);PO(sk+1600,32);PQCLEAN_MLKEM512_CLEAN_crypto_kem_dec(s2,ct,sk);a=e("decapsulation (s, z)",a);DE(s1,32);DE(s2,32);printf("shared secrets equal: %d\n",!memcmp(s1,s2,32));
 ct[5]^=1;PQCLEAN_MLKEM512_CLEAN_crypto_kem_dec(s2,ct,sk);a=e("decapsulation, changed ct",a);return 0;}
