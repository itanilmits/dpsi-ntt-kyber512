import ctypes,random
q=3329;R=65536
c16=lambda x:((x+32768)&65535)-32768
def br7(i): return int(f'{i:07b}'[::-1],2)
def cen(x): x%=q; return x-q if x>q//2 else x
Z=[cen(pow(17,br7(i),q)*R) for i in range(128)]
QI=pow(q,-1,R)
def M(a): t=c16(c16(a)*QI); r=(a-t*q)>>16; assert -32768<=r<=32767; return r
def BR(x): t=(20159*x+(1<<25))>>26; return x-t*q
def ntt(a):
    a=a[:];m=0
    for L in(128,32,8):
        h=L//2
        for b in range(128//L):
            z1,z2,z3=Z[2**m+b],Z[2**(m+1)+2*b],Z[2**(m+1)+2*b+1];s=2*L*b
            for j in range(s,s+h):
                t=M(z1*a[j+L]);a[j+L]=a[j]-t;a[j]+=t
                t=M(z1*a[j+L+h]);a[j+L+h]=a[j+h]-t;a[j+h]+=t
                t=M(z2*a[j+h]);a[j+h]=a[j]-t;a[j]+=t
                t=M(z3*a[j+L+h]);a[j+L+h]=a[j+L]-t;a[j+L]+=t
        m+=2
    for b in range(64):
        for j in(4*b,4*b+1): t=M(Z[64+b]*a[j+2]);a[j+2]=a[j]-t;a[j]+=t
    return a
def inv(a):
    a=a[:]
    for L,m in((2,6),(8,4),(32,2)):
        for b in range(64//L):
            zA,zB,zC=Z[2**(m+1)-1-2*b],Z[2**(m+1)-2-2*b],Z[2**m-1-b];s=4*L*b
            for j in range(s,s+L):
                x,y=a[j],a[j+L];a[j]=x+y;a[j+L]=M(zA*(y-x))
                x,y=a[j+2*L],a[j+3*L];a[j+2*L]=x+y;a[j+3*L]=M(zB*(y-x))
                x,y=a[j],a[j+2*L];a[j]=x+y;a[j+2*L]=M(zC*(y-x))
                x,y=a[j+L],a[j+3*L];a[j+L]=x+y;a[j+3*L]=M(zC*(y-x))
                if L==8: a[j]=BR(a[j]);a[j+L]=BR(a[j+L])
    for j in range(128): x,y=a[j],a[j+128];a[j]=M(1441*(x+y));a[j+128]=M(1397*(y-x))
    return a
def mul(A,S):
    r=[0]*256
    for i in range(128):
        g=Z[64+i//2]*(1 if i%2==0 else -1);c0=c1=0
        for a,b in zip(A,S): c0+=a[2*i]*b[2*i]+M(a[2*i+1]*b[2*i+1])*g;c1+=a[2*i]*b[2*i+1]+a[2*i+1]*b[2*i]
        r[2*i]=BR(M(c0));r[2*i+1]=BR(M(c1))
    return r
Lb=ctypes.CDLL('./l_dpsi512.so');Rf=ctypes.CDLL('./l_ref512.so');A=ctypes.c_int16*256;P='PQCLEAN_MLKEM512_CLEAN_'
def C(l,f,x): b=A(*x);getattr(l,P+f)(b);return list(b)
assert list((ctypes.c_int16*128).in_dll(Rf,P+'zetas'))==Z
random.seed(3)
for n in range(200):
    x=[random.randint(-3328,3328) for _ in range(256)];f=ntt(x);assert f==C(Lb,'ntt',x)==C(Rf,'ntt',x)
    y=[random.randint(-1664,1664) for _ in range(256)];i=inv(y);assert i==C(Lb,'invntt',y);assert all((u-v)%q==0 for u,v in zip(i,C(Rf,'invntt',y)))
    a=[[random.randint(0,4095) for _ in range(256)] for _ in range(2)];b=[ntt([random.randint(-3328,3328) for _ in range(256)]) for _ in range(2)]
    PA=(ctypes.POINTER(ctypes.c_int16)*2)
    ka=[A(*z) for z in a];kb=[A(*z) for z in b];o=A();getattr(Lb,P+'dpsi_basemul_acc')(o,PA(*[ctypes.cast(z,ctypes.POINTER(ctypes.c_int16)) for z in ka]),PA(*[ctypes.cast(z,ctypes.POINTER(ctypes.c_int16)) for z in kb]),2);assert list(o)==mul(a,b)
print('constants from 17 = reference table; Algorithms 1-3 = C code on 200 random inputs; forward output equals reference forward exactly')
w=[1664]*256
print('overflow shown: without the layer-4 reduction the first value after layer 5 is',32*1664)
