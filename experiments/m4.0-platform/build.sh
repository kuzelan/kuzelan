#!/bin/bash
# Run once per case in a new M2.6 builder with no network.
set -euo pipefail
export SOURCE_DATE_EPOCH=1700000000 PYTHONHASHSEED=0 LC_ALL=C
cd /tmp
mkdir -p src/kernel
tar -xzf /inputs/seL4.tar.gz --strip-components=1 -C src/kernel
header=src/kernel/include/arch/arm/armv/armv8-a/64/armv/vcpu.h
opts=()
case "$1" in
    upstream|patched) ;; # Leave user cache access at the upstream default.
    broken|restricted) opts+=(-DKernelAArch64UserCacheEnable=OFF) ;;
    *) exit 2 ;;
esac
# Temporary seL4/seL4#1892. The host checks the entire source archive and
# the exact SHA-256 of the resulting header for every build, including controls.
if [[ $1 == patched || $1 == restricted ]]; then
    sed -i '/^#define SCTLR_NATIVE_USER_CACHE_OPS$/s/$/ 0/' "$header"
fi
sha256sum "$header" > /out/header.sha256
aarch64-linux-gnu-gcc --version > /out/toolchain.txt
cmake -S src/kernel -B build -G Ninja -DCROSS_COMPILER_PREFIX=aarch64-linux-gnu- \
    -DCMAKE_TOOLCHAIN_FILE=/tmp/src/kernel/gcc.cmake -DQEMU_DTB=/inputs/virt.dtb \
    -DKernelPlatform=qemu-arm-virt -DKernelSel4Arch=aarch64 -DKernelArmHypervisorSupport=ON \
    -DKernelIsMCS=ON -DKernelMaxNumNodes=1 -DKernelVerificationBuild=ON \
    -DKernelDebugBuild=OFF -DKernelPrinting=OFF -DKernelFastpath=ON \
    -DKernelRootCNodeSizeBits=17 -DKernelMaxNumBootinfoUntypedCaps=230 \
    -DKernelArmExportPCNTUser=OFF -DKernelArmExportPTMRUser=OFF \
    -DKernelArmExportVCNTUser=OFF -DKernelArmExportVTMRUser=OFF "${opts[@]}"
cp build/CMakeCache.txt build/gen_config/kernel/gen_config.{h,json} /out/
ninja -C build -j4 kernel_all_pp_wrapper
cp build/kernel_all_pp.c /out/
ninja -C build -j4 kernel.elf
cp build/kernel.elf /out/
find build \( -name platform_gen.json -o -name invocations_all.json \) -exec cp {} /out/ \;
aarch64-linux-gnu-objdump -d build/kernel.elf > /out/disassembly.txt
