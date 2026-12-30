#!/usr/bin/env bash
#
# mayhem/build.sh — build ADIOS2 (serial, static) twice: sanitized for the fuzz harnesses, and with
# normal flags for the known-answer oracle used by mayhem/test.sh. Everything ADIOS2 needs is vendored
# in thirdparty/, so the build is air-gapped and re-runnable.
set -euo pipefail

[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"
B="$SRC/build"          # `build/` is gitignored upstream, so a `git clean -ffdX` removes all of it

# Optional features off: no network, MPI or external library is needed, and ADIOS2's AUTO options
# must not pick up whatever happens to be installed.
ADIOS_OPTS=(
  -G Ninja
  -DBUILD_SHARED_LIBS=OFF -DBUILD_TESTING=OFF -DADIOS2_BUILD_EXAMPLES=OFF -DADIOS2_RUN_INSTALL_TEST=OFF
  -DADIOS2_USE_MPI=OFF -DADIOS2_USE_Fortran=OFF -DADIOS2_USE_Python=OFF -DADIOS2_USE_HDF5=OFF
  -DADIOS2_USE_HDF5_VOL=OFF -DADIOS2_USE_SST=OFF -DADIOS2_USE_ZeroMQ=ON -DADIOS2_USE_DataMan=ON
  -DADIOS2_USE_BigWhoop=OFF -DADIOS2_USE_Blosc2=OFF -DADIOS2_USE_BZip2=OFF -DADIOS2_USE_Caliper=OFF
  -DADIOS2_USE_ZFP=OFF -DADIOS2_USE_SZ=OFF -DADIOS2_USE_SZ3=OFF -DADIOS2_USE_LIBPRESSIO=OFF
  -DADIOS2_USE_MGARD=OFF -DADIOS2_USE_MGARD_MDR=OFF -DADIOS2_USE_PRODM=OFF -DADIOS2_USE_PNG=OFF
  -DADIOS2_USE_DAOS=OFF -DADIOS2_USE_SysVShMem=OFF -DADIOS2_USE_UCX=OFF -DADIOS2_USE_Sodium=OFF
  -DADIOS2_USE_Catalyst=OFF -DADIOS2_USE_Campaign=ON -DADIOS2_USE_OpenSSL=OFF -DADIOS2_USE_XRootD=OFF
  -DADIOS2_USE_CURL=OFF -DADIOS2_USE_Profiling=OFF -DADIOS2_USE_PIP=OFF
  -DCMAKE_BUILD_TYPE=Release
)

# SanCov on the library AND the harness (the engine itself is linked only into the harness binaries).
# `enum` is relaxed project-wide: the BP readers cast raw file bytes to enums (e.g. CharacteristicID in
# BPBase.tcc) and then switch on them with a default/throw arm, so a corrupt byte is "load of value N,
# not a valid value for type" on nearly every mutated input and would end each run on that one benign
# report. ASan and every other UBSan check stay on and halting.
FUZZ_FLAGS="-O1 $SANITIZER_FLAGS -fno-sanitize=enum -fsanitize=fuzzer-no-link $DEBUG_FLAGS"

# 1) Sanitized ADIOS2 (DWARF 3) for the fuzzers.
cmake -S "$SRC" -B "$B/fuzz" "${ADIOS_OPTS[@]}" \
  -DCMAKE_INSTALL_PREFIX="$B/fuzz-install" \
  -DCMAKE_C_FLAGS="$FUZZ_FLAGS" \
  -DCMAKE_CXX_FLAGS="$FUZZ_FLAGS"
# Vendored FFS (thirdparty/ffs) is C that computes struct offsets with the classic offsetof idiom
# `&((T*)0)->member` (FMOffset in fm_formats.c) and loads 64-bit values from unaligned wire buffers
# (ffs.c). UBSan's `null`, `object-size` and `alignment` checks report those on every valid BP5 file.
# Drop exactly those three checks, only for FFS's own objects; ASan, all other UBSan checks, and
# the whole of ADIOS2 proper stay on and halting.
sed -i -e '/^build thirdparty\/ffs\/ffs\/CMakeFiles\/ffs\.dir\/.*\.c\.o: /,/^$/ { /no-sanitize=null,object-size,alignment/! s/^  FLAGS = .*/& -fno-sanitize=null,object-size,alignment/ }' "$B/fuzz/build.ninja"
cmake --build "$B/fuzz" -j"$MAYHEM_JOBS"
cmake --install "$B/fuzz" >/dev/null

# 2) Harnesses (fuzzer + -standalone reproducer), linked against the sanitized static ADIOS2.
cmake -S "$SRC/mayhem" -B "$B/harness" -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DADIOS2_DIR="$B/fuzz-install/lib/cmake/adios2" -DOUT_DIR="$SRC" -DADIOS_SRC="$SRC" -DADIOS_BUILD="$B/fuzz" -DLSAN_OFF_SRC="$SRC/mayhem/lsan_off.cc" \
  -DCMAKE_C_FLAGS="$FUZZ_FLAGS" \
  -DCMAKE_CXX_FLAGS="$FUZZ_FLAGS"
cmake --build "$B/harness" -j"$MAYHEM_JOBS"

# 3) Known-answer oracle (normal flags, no sanitizer) for test.sh.
cmake -S "$SRC" -B "$B/tests" "${ADIOS_OPTS[@]}" \
  -DCMAKE_INSTALL_PREFIX="$B/tests-install" \
  -DCMAKE_C_FLAGS="$COVERAGE_FLAGS" -DCMAKE_CXX_FLAGS="$COVERAGE_FLAGS"
cmake --build "$B/tests" -j"$MAYHEM_JOBS"
cmake --install "$B/tests" >/dev/null
cmake -S "$SRC/mayhem" -B "$B/oracle" -G Ninja -DCMAKE_BUILD_TYPE=Release -DMAYHEM_ORACLE=ON \
  -DADIOS2_DIR="$B/tests-install/lib/cmake/adios2" -DOUT_DIR="$B/oracle-bin" \
  -DCMAKE_CXX_FLAGS="$COVERAGE_FLAGS"
cmake --build "$B/oracle" -j"$MAYHEM_JOBS"
