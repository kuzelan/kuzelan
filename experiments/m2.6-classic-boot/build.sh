#!/bin/bash
set -euo pipefail
export SOURCE_DATE_EPOCH=1700000000 PYTHONHASHSEED=0
# Host validates every input against sources.json before the offline build.
test "$(aarch64-linux-gnu-gcc -dumpfullversion)" = 12.2.0
test "$(cmake --version | head -1)" = "cmake version 3.25.1"
test "$(ninja --version)" = 1.11.1
aarch64-linux-gnu-ld --version | grep -q ' 2.40$'
while read -r name path; do
    mkdir -p "src/$path"
    tar -xzf "/inputs/$name.tar.gz" --strip-components=1 -C "src/$path"
done < /out/inputs
common=(-G Ninja -DCROSS_COMPILER_PREFIX=aarch64-linux-gnu- -DCMAKE_TOOLCHAIN_FILE=/tmp/src/kernel/gcc.cmake)
if [[ $1 = pi ]]; then
    cmake -S src/kernel -B build -C src/kernel/configs/AARCH64_bcm2711_verified.cmake "${common[@]}"
    ninja -C build -j6 kernel.elf kernel_all_pp_wrapper
else
    cp /classic/{CMakeLists.txt,spec.c} src/
    aarch64-linux-gnu-objcopy -O binary --pad-to 0x401000 /out/task.elf src/task.bin
    test "$(stat -c %s src/task.bin)" = 4096
    cp src/task.bin /out/
    cmake -S src -B build "${common[@]}" -DKernelPlatform=qemu-arm-virt \
        -DKernelSel4Arch=aarch64 -DKernelArmHypervisorSupport=ON -DKernelIsMCS=OFF \
        -DLibUtilsDefaultZfLogLevel=3 -DCapDLLoaderMaxObjects=32 \
        -DKernelMaxNumNodes=1 -DKernelVerificationBuild=OFF -DKernelDebugBuild=ON \
        -DKernelPrinting=ON -DKernelFastpath=ON -DElfloaderImage=elf -DQEMU_DTB=/out/virt.dtb
    ninja -C build -j6
fi
if [[ $1 = pi ]]; then
    kernel=build
    cp src/kernel/configs/{AARCH64_bcm2711_verified.cmake,include/AARCH64_verified_include.cmake} /out/
else
    kernel=build/kernel
    ninja -C build kernel_all_pp_wrapper
    cp build/images/classic-image-arm-qemu-arm-virt /out/image.elf
    cp build/classic /out/root.elf
    cp build/capdl/capdl-loader-app/gen_config/capdl_loader_app/gen_config.h /out/loader.h
fi
cp build/CMakeCache.txt "$kernel"/{kernel.elf,kernel_all_pp.c,gen_headers/arch/api/syscall.h,gen_config/kernel/gen_config.h} /out/
dpkg-query -W > /out/packages.tsv
