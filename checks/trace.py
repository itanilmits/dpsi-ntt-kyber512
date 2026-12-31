"""Runs functions of the exact board firmware (ELF) in Unicorn with many different secrets and hashes the full trace
(every instruction address and every load/store address). One single hash = no secret-dependent control flow or address."""
import sys,random,hashlib,struct,zlib
from unicorn import *; from unicorn.arm_const import *
from elftools.elf.elffile import ELFFile
def load(path):
    f=ELFFile(open(path,'rb'));u=Uc(UC_ARCH_ARM,UC_MODE_THUMB|UC_MODE_MCLASS);u.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_M4);u.mem_map(0x08000000,0x200000);u.mem_map(0x20000000,0xA0000);u.mem_map(0x30000000,0x10000)
    for s in f.iter_segments():
        if s['p_type']=='PT_LOAD' and s['p_filesz']:
            u.mem_write(s['p_paddr'],s.data())
            if s['p_vaddr']!=s['p_paddr']: u.mem_write(s['p_vaddr'],s.data())
    S={s.name:s['st_value'] for s in f.get_section_by_name('.symtab').iter_symbols()}
    # the C library allocator (hash contexts only) is replaced by a simple stack allocator; its requests are public sizes
    # malloc: r0=*p; *p+=0x200   free: *p-=0x200   (counter kept at 0x20090000, blocks from 0x20090200)
    def asm(t):
        import subprocess;open('/tmp/x.s','w').write('.syntax unified\n.thumb\n'+t);subprocess.run('arm-none-eabi-as -mcpu=cortex-m4 /tmp/x.s -o /tmp/x.o && arm-none-eabi-objcopy -O binary /tmp/x.o /tmp/x.bin',shell=True,check=True);return open('/tmp/x.bin','rb').read()
    u.mem_write(S['malloc']&~1,b'');P1=0x30001000;P2=0x30001100
    u.mem_write(P1,asm('movw r3,#0\nmovt r3,#0x2009\nldr r0,[r3]\nadd r1,r0,#0x200\nstr r1,[r3]\nbx lr\n'))
    u.mem_write(P2,asm('movw r3,#0\nmovt r3,#0x2009\nldr r0,[r3]\nsub r1,r0,#0x200\nstr r1,[r3]\nbx lr\n'))
    for n,t in(('_malloc_r',P1),('_free_r',P2)): u.mem_write(S[n]&~1,asm(f'ldr pc,[pc,#0]\n.word {t|1}\n'))
    u.mem_write(0x20090000,struct.pack('<I',0x20090200))
    return u,S
H=[0,0,0]
def hooks(u):
    pk=struct.Struct('<I').pack;pm=struct.Struct('<IB').pack;crc=zlib.crc32
    def c(u,ad,sz,_): H[0]=crc(pk(ad),H[0]);H[1]+=1
    def m(u,t,ad,sz,v,_): H[2]=crc(pm(ad,t&255),H[2])
    u.hook_add(UC_HOOK_CODE,c);u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,m)
def call(u,a,*args,trace=True):
    H[:]=[0,0,0];u.reg_write(UC_ARM_REG_SP,0x2008FF00);u.reg_write(UC_ARM_REG_LR,0x30000001)
    for r,v in zip((UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3),args): u.reg_write(r,v)
    u.emu_start(a|1,0x30000000);assert u.reg_read(UC_ARM_REG_PC)==0x30000000
    return tuple(H)
A=0x20040000;rb=lambda n:bytes(random.getrandbits(8) for _ in range(n));random.seed(29122026)
import os
for v in('ref','dpsi'):
    u,S=load(os.path.dirname(os.path.abspath(__file__))+f'/../DPSINTT/cortex_m4/board/build/dpsintt_{v}_16mhz.elf');hooks(u);g=lambda n:next(a for k,a in S.items() if k.endswith('CLEAN_'+n))
    def poly(B,n): return struct.pack('<%dh'%n,*[random.choice((-B,B,0)) if random.random()<.1 else random.randint(-B,B) for _ in range(n)])
    N=int(sys.argv[2])
    for nm,fn,B,args,sz in(('forward NTT','ntt',3328,(A,),256),('poly_ntt','poly_ntt',3328,(A,),256),('inverse NTT','invntt',1664,(A,),256),('multiply and add','polyvec_basemul_acc_montgomery',3328,(A+0x2000,A,A+0x1000),None)):
        T=set()
        for _ in range(N):
            if sz: u.mem_write(A,poly(B,sz))
            else: u.mem_write(A,poly(4095,512));u.mem_write(A+0x1000,poly(3328,512))
            T.add(call(u,g(fn),*args))
        print(f'{v:4s} {nm:18s} secrets {N} distinct traces {len(T)} instructions {sorted({t[1] for t in T})}',flush=True)
    M=int(sys.argv[1]);pk,sk,ct,ss=A,A+0x1000,A+0x2000,A+0x3000;co=A+0x4000
    u.mem_write(co,rb(64));call(u,g('crypto_kem_keypair_derand'),pk,sk,co,trace=False);T=set()
    for _ in range(M): u.mem_write(co,rb(32));T.add(call(u,g('crypto_kem_enc_derand'),ct,ss,pk,co))
    print(f'{v:4s} encapsulation      messages {M} distinct traces {len(T)} instructions {sorted({t[1] for t in T})}',flush=True)
    T=set();good=bytes(u.mem_read(sk,1632));ctb=bytes(u.mem_read(ct,768));k1=bytes(u.mem_read(ss,32));call(u,g('crypto_kem_dec'),ss,ct,sk,trace=False);print(v,'emulated key exchange correct:',k1==bytes(u.mem_read(ss,32)) and k1!=bytes(32))
    for i in range(M):   # same public key, matrix and ciphertext; fresh secret vector and z; half with the valid key
        s=bytearray(good)
        if i%2: s[0:768]=b''.join((lambda a,b:bytes((a&255,a>>8|(b&15)<<4,b>>4)))(random.randrange(3329),random.randrange(3329)) for _ in range(256));s[1600:]=rb(32)
        u.mem_write(sk,bytes(s));T.add(call(u,g('crypto_kem_dec'),ss,ct,sk))
    print(f'{v:4s} decapsulation      secret keys {M} distinct traces {len(T)} instructions {sorted({t[1] for t in T})}',flush=True)
