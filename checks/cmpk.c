/* reference vs DPSI-NTT: N random key exchanges + one mutated ciphertext each, for one level */
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <dlfcn.h>
#include <stdlib.h>
typedef int(*F2)(uint8_t*,uint8_t*,const uint8_t*);typedef int(*F3)(uint8_t*,uint8_t*,const uint8_t*,const uint8_t*);typedef int(*FD)(uint8_t*,const uint8_t*,const uint8_t*);
static uint64_t s=1;static void rb(uint8_t*o,int n){while(n--){s^=s<<13;s^=s>>7;s^=s<<17;*o++=s>>24;}}
int main(int c,char**v){int K=atoi(v[1]),N=atoi(v[2]),bad=0;s=20261229+K;int cl=K==512?768:K==768?1088:1568;void*h[2];F2 kg[2];F3 en[2];FD de[2];char b[99];
 for(int i=0;i<2;i++){sprintf(b,"./l_%s%d.so",i?"dpsi":"ref",K);h[i]=dlopen(b,RTLD_NOW|RTLD_LOCAL);if(!h[i]){puts(dlerror());return 1;}
 sprintf(b,"PQCLEAN_MLKEM%d_CLEAN_crypto_kem_keypair_derand",K);kg[i]=(F2)dlsym(h[i],b);sprintf(b,"PQCLEAN_MLKEM%d_CLEAN_crypto_kem_enc_derand",K);en[i]=(F3)dlsym(h[i],b);sprintf(b,"PQCLEAN_MLKEM%d_CLEAN_crypto_kem_dec",K);de[i]=(FD)dlsym(h[i],b);}
 for(int n=0;n<N;n++){uint8_t r[96],pk[2][1600]={{0}},sk[2][3200]={{0}},ct[2][1600]={{0}},ss[2][4][32];rb(r,96);uint8_t x[3];rb(x,3);
  for(int i=0;i<2;i++){kg[i](pk[i],sk[i],r);en[i](ct[i],ss[i][0],pk[i],r+64);de[i](ss[i][1],ct[i],sk[i]);uint8_t m[1600];memcpy(m,ct[i],1600);m[(x[0]|x[1]<<8)%cl]^=1<<(x[2]&7);de[i](ss[i][2],m,sk[i]);memset(ss[i][3],0,32);}
  bad+=memcmp(pk[0],pk[1],1600)||memcmp(sk[0],sk[1],3200)||memcmp(ct[0],ct[1],1600)||memcmp(ss[0],ss[1],128)||memcmp(ss[1][0],ss[1][1],32)||!memcmp(ss[1][0],ss[1][2],32);}
 printf("ML-KEM-%d: %d key exchanges, %d differences\n",K,N,bad);return 0;}
