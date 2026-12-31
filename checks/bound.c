/* Exhaustive checks behind the overflow proof (16-bit storage) + instrumented worst-case search */
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#define Q 3329
#define QINV -3327
static int mont(int64_t a){int16_t t=(int16_t)((int16_t)a*QINV);return (int)((a-(int64_t)t*Q)>>16);}
static int barr(int a){int v=20159;int t=(v*a+(1<<25))>>26;return a-t*Q;}
extern const int16_t PQCLEAN_MLKEM512_CLEAN_zetas[128];
#define Z PQCLEAN_MLKEM512_CLEAN_zetas
static int md(long x){x%=Q;return x<0?x+Q:x;}
static uint64_t s=7;static unsigned rn(){s^=s<<13;s^=s>>7;s^=s<<17;return s>>20;}
static int MX[8],IMX[8],PMX;static long viol;
#define ST(x,l,A) ({int _x=(x);if(abs(_x)>A[l])A[l]=abs(_x);if(_x>32767||_x<-32768)viol++;_x;})
static void fwd(int*r){int k=1;for(int l=0,len=128;len>=2;len>>=1,l++)for(int st=0;st<256;st+=2*len){int z=Z[k++];for(int j=st;j<st+len;j++){int t=mont((int64_t)z*r[j+len]);if(abs(t)>PMX)PMX=abs(t);int u=r[j];r[j+len]=ST(u-t,l+1,MX);r[j]=ST(u+t,l+1,MX);}}}
static void inv(int*r){int k=127;for(int l=0,len=2;len<=128;len<<=1,l++)for(int st=0;st<256;st+=2*len){int z=Z[k--];for(int j=st;j<st+len;j++){int t=r[j];int a=ST(t+r[j+len],l+1,IMX),b=ST(r[j+len]-t,l+1,IMX);if(l==3)a=barr(a);if(l==6){a=mont((int64_t)a*1441);b=mont((int64_t)1397*b);}else b=mont((int64_t)z*b);r[j]=a;r[j+len]=b;}}}
int main(){
 int Ri=169; /* 2^-16 mod q */ long bad=0;int mp=0,mz=0;
 int zs[131];for(int i=0;i<128;i++){zs[i]=Z[i];if(abs(Z[i])>mz)mz=abs(Z[i]);}zs[128]=1441;zs[129]=1397;zs[130]=1353;
 for(int i=0;i<131;i++)for(int sg=-1;sg<=1;sg+=2)for(int v=-32768;v<=32767;v++){int r=mont((int64_t)sg*zs[i]*v);if(abs(r)>mp)mp=abs(r);if(md(r)!=md((long)md((long)sg*zs[i]*v)*Ri))bad++;}
 printf("constants: max |zeta| %d; Montgomery products checked %ld; wrong %ld; max |output| %d\n",mz,131L*2*65536,bad,mp);
 bad=0;int mb=0;for(int a=-32768;a<=32767;a++){int r=barr(a);if(abs(r)>mb)mb=abs(r);if(md(r)!=md(a))bad++;}
 printf("Barrett inputs checked 65536; wrong %ld; max |output| %d\n",bad,mb);
 printf("merged constant: mont(zeta_1*1441)=%d (zeta_1=%d)\n",mont((int64_t)Z[1]*1441),Z[1]);
 /* random + hill-climbing worst-case search */
 int r[256],best[256],w[256];
 for(int m=0;m<2;m++){int B=m?1664:3328;int*A=m?IMX:MX;
  for(int n=0;n<200000;n++){for(int i=0;i<256;i++)r[i]=n%3==0?(rn()&1?B:-B):n%3==1?(int)(rn()%(2*B+1))-B:(((i>>(n%8))&1)?B:-B);m?inv(r):fwd(r);}
  for(int l=1;l<=7;l++){int cur=0;for(int rs=0;rs<6;rs++){for(int i=0;i<256;i++)best[i]=rn()&1?B:-B;int sc=0;for(int n=0;n<6000;n++){int o=rn()%256,ov=best[o];best[o]=(rn()&3)?-best[o]:(int)(rn()%(2*B+1))-B;for(int i=0;i<256;i++)w[i]=best[i];int sv=A[l];A[l]=0;m?inv(w):fwd(w);int g=A[l];if(g>sv)sv=g;A[l]=sv;if(g>=sc)sc=g;else best[o]=ov;}if(sc>cur)cur=sc;}}
  printf("%s: largest |value| seen after layers 1..7:",m?"inverse":"forward");for(int l=1;l<=7;l++)printf(" %d",A[l]);puts("");}
 printf("largest |product| in forward %d; 16-bit violations %ld\n",PMX,viol);
 for(int k=2;k<=4;k++){int64_t p=(int64_t)4095*26624,c0=k*(p+(int64_t)2*0+(int64_t)3328*1664),c1=k*2*p;int64_t mx=c1>c0?c1:c0;printf("k=%d: |a1 b1| %ld (limit q*2^15 = %ld); accumulator max %ld (2^31-q*2^15 = %ld); after Montgomery %ld\n",k,(long)p,(long)Q<<15,(long)mx,(1L<<31)-((long)Q<<15),(long)((mx+((int64_t)Q<<15))>>16));}
 return 0;}
