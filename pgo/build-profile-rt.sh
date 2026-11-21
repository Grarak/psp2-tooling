#!/bin/bash
# build-profile-rt.sh LLVM_SRC OUT.a: LLVM's profile runtime (compiler-rt/lib/profile) for the Vita,
# for apps built with clang -fprofile-instr-generate. LLVM_SRC is an llvm-project tree of the same
# release as that clang (CC, default clang; AR, default llvm-ar): the raw profile's format is the
# release's. Its Linux platform file is replaced by InstrProfilingPlatformVita.c, the POSIX pieces
# newlib lacks by vita_profile_shims.c.
set -e
src=$1
out=$2
here=$(cd "$(dirname "$0")" && pwd)
[ -f "$src/compiler-rt/lib/profile/InstrProfiling.c" ] || { echo "no compiler-rt in $src"; exit 1; }
sys=${VITASDK:-/usr/local/vitasdk}/arm-vita-eabi
cc=${CC:-clang}
ar=${AR:-llvm-ar}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
flags=(--target=armv7a-none-eabihf --sysroot="$sys" -mcpu=cortex-a9 -mfpu=neon -mthumb -fno-pic
       -O2 -D__vita__=1 -DCOMPILER_RT_HAS_ATOMICS=1 -I"$src/compiler-rt/include"
       -I"$src/compiler-rt/lib/profile")
for f in InstrProfiling InstrProfilingBuffer InstrProfilingFile InstrProfilingInternal \
         InstrProfilingMerge InstrProfilingMergeFile InstrProfilingNameVar InstrProfilingUtil \
         InstrProfilingValue InstrProfilingVersionVar InstrProfilingWriter; do
    "$cc" "${flags[@]}" -c "$src/compiler-rt/lib/profile/$f.c" -o "$tmp/$f.o"
done
"$cc" "${flags[@]}" -c "$here/InstrProfilingPlatformVita.c" -o "$tmp/platform.o"
"$cc" "${flags[@]}" -c "$here/vita_profile_shims.c" -o "$tmp/shims.o"
rm -f "$out"
"$ar" rcs "$out" "$tmp"/*.o
echo "$out: $(ls "$tmp"/*.o | wc -l) objects"
