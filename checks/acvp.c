/* Runs NIST ACVP ML-KEM vectors (FIPS 203): keyGen (d||z), encapsulation (m), decapsulation incl. modified ciphertexts */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "kem.h"
#include "params.h"
#define C2(a,b) a##b
#define C1(a,b) C2(a,b)
#define N(x) C1(PRE,x)
static unsigned hx(const char*s,unsigned char*o){unsigned n=strlen(s)/2;for(unsigned i=0;i<n;i++){unsigned v;sscanf(s+2*i,"%2x",&v);o[i]=v;}return n;}
static char L[20000];static unsigned char a[4000],b[4000],c[4000],d[4000],pk[4000],sk[4000],ct[4000],ss[64];
int main(int ac,char**av){FILE*f=fopen(av[1],"r");int ok[3]={0},t[3]={0};
 while(fgets(L,sizeof L,f)){char*q[6];int n=0;for(char*p=strtok(L," \n");p&&n<6;p=strtok(0," \n"))q[n++]=p;if(strcmp(q[1],LVL))continue;
  if(*q[0]=='G'){hx(q[2],a);unsigned x=hx(q[3],b),y=hx(q[4],c);N(crypto_kem_keypair_derand)(pk,sk,a);t[0]++;ok[0]+=!memcmp(pk,b,x)&&!memcmp(sk,c,y);}
  if(*q[0]=='E'){hx(q[2],a);hx(q[3],b);unsigned x=hx(q[4],c);hx(q[5],d);N(crypto_kem_enc_derand)(ct,ss,b,a);t[1]++;ok[1]+=!memcmp(ct,c,x)&&!memcmp(ss,d,32);}
  if(*q[0]=='D'){hx(q[2],a);hx(q[3],c);hx(q[4],d);N(crypto_kem_dec)(ss,c,a);t[2]++;ok[2]+=!memcmp(ss,d,32);}}
 printf("ML-KEM-%s keyGen %d/%d encaps %d/%d decaps %d/%d\n",LVL,ok[0],t[0],ok[1],t[1],ok[2],t[2]);return 0;}
