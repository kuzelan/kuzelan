#!/bin/bash
# Offline generation inside a fresh disposable builder. The launcher verifies all archives.
set -euo pipefail
cd /tmp
export L4V_ARCH=AARCH64 L4V_PLAT=bcm2711 SOURCE_ROOT=/tmp/src/kernel
export SOURCE_DATE_EPOCH=1700000000 PYTHONHASHSEED=0
mkdir -p src/kernel l4v
tar -xzf /inputs/seL4.tar.gz -C src/kernel --strip-components=1
tar -xzf /inputs/l4v.tar.gz -C l4v --strip-components=1
ln -s src/kernel seL4
cd l4v
build=spec/cspec/c/build/AARCH64
make -C spec/cspec/c KERNEL_BUILD_ROOT=/tmp/build /tmp/build/kernel_all.c_pp
# Reject a change from the M2.6 preprocessed kernel or generated profile.
sha256sum -c <<'SUMS'
30d1987d2a700c72b8b50aef0b868cf17e1295ada43024feff13973286ca80ce  /tmp/build/kernel_all.c_pp
8a0926cac576cd47caed20b82de3bdba53b3f373008a8862a2ce062f49d54648  /tmp/build/gen_config/kernel/gen_config.h
SUMS
case $1 in
prepare)
    # No Git checkout. Supply the three document metadata files from the pinned archives.
    cp /tmp/seL4/VERSION spec/abstract/document/VERSION.tex
    printf %s "$PWD" > spec/abstract/document/git-root.tex
    printf %s 3f1683ca0e020a1 > spec/abstract/document/gitrev.tex
    make -C spec design-spec
    cmp spec/cspec/c/config-build/AARCH64/gen_config/kernel/gen_config.h /tmp/build/gen_config/kernel/gen_config.h
    # Use the upstream parser generators with the Isabelle distribution's Poly/ML.
    case $(uname -m) in
        aarch64) platform=arm64-linux ;;
        x86_64) platform=x86_64-linux ;;
        *) exit 2 ;;
    esac
    poly=polyml-5.9.2-2/$platform
    tar -xzf /inputs/polyml.tar.gz -C /tmp "$poly"
    make -C tools/c-parser SML_COMPILER=poly ML_HOME="/tmp/$poly" \
        POLYCC="/tmp/$poly/polyc" c-parser-deps
    mkdir -p "$build"/generated/{arch/object,sel4}
    cp /tmp/build/kernel_all.c_pp /tmp/build/gen_config/kernel/gen_config.h /tmp/build/CMakeCache.txt /out/
    cp /tmp/build/kernel_all.c_pp "$build/"
    tar -cf /out/repo.tar -C /tmp l4v
    ;;
finish)
    test -s /out/umm_types.txt
    cmp /tmp/build/kernel_all.c_pp /out/kernel_all.c_pp
    cp /out/umm_types.txt /tmp/build/
    ninja -C /tmp/build kernel_theories
    mkdir -p spec/cspec/c/build
    mv /tmp/build "$build"
    tar -cf /out/generated.tar "$build/generated"
    ;;
*) exit 2 ;;
esac
