#!/bin/sh
# Repeats the PC checks of the paper (Linux, gcc). Optional: valgrind; Python 3 with unicorn and pyelftools plus arm-none-eabi-gcc for the traces.
set -e
cd "$(dirname "$0")"; mkdir -p build
C="../DPSINTT/cortex_m4/pqclean/common"
for v in ref dpsi; do for k in 512 768 1024; do
  gcc -O2 -fsanitize=undefined -I$v$k -I$C -DPRE=PQCLEAN_MLKEM${k}_CLEAN_ -DLVL="\"$k\"" acvp.c rnd.c $v$k/*.c $C/fips202.c -o build/acvp_$v$k
  printf "%s: " $v; build/acvp_$v$k acvp_vectors.txt
  gcc -O2 -shared -fPIC -I$v$k -I$C rnd.c $v$k/*.c $C/fips202.c -o build/l_$v$k.so
done; done
gcc -O2 cmpk.c -ldl -o build/cmpk
(cd build && for k in 512 768 1024; do ./cmpk $k ${1:-100000}; done)
gcc -O2 -Iref512 bound.c ref512/ntt.c ref512/reduce.c -o build/bound && build/bound
(cd build && python3 ../pseudo.py)
if command -v valgrind >/dev/null; then
  for v in ref512 dpsi512 leak; do for o in O1 O2 O3 Os; do
    gcc -g -$o -I$v -I$C ctg.c rnd.c $v/*.c $C/fips202.c -o build/ct && echo "== $v -$o" && valgrind -q --error-limit=no build/ct 2>/dev/null
  done; done
fi
echo "Traces of the board firmware (several hours): python3 trace.py 100 1000"
