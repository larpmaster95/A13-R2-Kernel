#!/usr/bin/env bash
# Baseline only. No patches, boot images, firmware installation, or policy changes.
set -euo pipefail
root="$(pwd)"
archive="$(realpath "${1:?Supply Samsung source zip}")"
work="$root/work"
results="$root/results"
mkdir -p "$results" "$work"
exec > >(tee "$results/build.log") 2>&1
trap 'code=$?; echo "Exit status: $code"; exit "$code"' EXIT
printf '%s  %s\n' 131d4172f6bbefff682003d40567afa964e58ddf1667fec40373d365eacbbea6 "$archive" | sha256sum -c -
mkdir -p "$work/kernel" "$work/clang" "$work/out"
unzip -p "$archive" Kernel.tar.gz | tar -xzf - -C "$work/kernel"
test -f "$work/kernel/arch/arm64/configs/a13x_defconfig"
head -n 6 "$work/kernel/Makefile" | tee "$results/source-version.txt"
cp "$work/kernel/arch/arm64/configs/a13x_defconfig" "$results/source-defconfig.txt"
# Toolchain versions from the Samsung archive's build script. Official AOSP branches.
curl --fail --location --retry 3 'https://android.googlesource.com/platform/prebuilts/clang/host/linux-x86/+archive/refs/heads/android11-release/clang-r383902.tar.gz' -o "$work/clang.tar.gz"
tar -xzf "$work/clang.tar.gz" -C "$work/clang"
# Use a verified historical tree containing the androidkernel tool aliases.
gcc_revision=6ca6746f5fafd7d1b162451dce2ae40741529e9e
git init "$work/gcc"
git -C "$work/gcc" remote add origin https://android.googlesource.com/platform/prebuilts/gcc/linux-x86/aarch64/aarch64-linux-android-4.9
git -C "$work/gcc" fetch --depth 1 origin "$gcc_revision"
git -C "$work/gcc" checkout --detach FETCH_HEAD
test "$(git -C "$work/gcc" rev-parse HEAD)" = "$gcc_revision"
ls -l "$work/gcc/bin" > "$results/gcc-bin-list.txt"
git -C "$work/gcc" rev-parse HEAD > "$results/gcc-revision.txt"
sha256sum "$work/clang.tar.gz" > "$results/clang-archive-sha256.txt"
rm "$work/clang.tar.gz"
cc="$work/clang/bin/clang"
"$cc" --version | tee "$results/clang-version.txt"
prefix="$work/gcc/bin/aarch64-linux-androidkernel-"
if [[ ! -x "${prefix}gcc" ]]; then
  echo 'Pinned AOSP GCC prefix missing or symlink target unavailable.'
  ls -l "$work/gcc/bin" > "$results/gcc-bin-list.txt"
  exit 1
fi
for tool in gcc as ld ar nm objcopy objdump; do
  if [[ ! -x "${prefix}${tool}" ]]; then
    echo "Missing required tool: ${prefix}${tool}"
    exit 1
  fi
done
"${prefix}gcc" --version | tee "$results/gcc-version.txt"
"${prefix}ld" --version > "$results/ld-version.txt"
"${prefix}gcc" -dumpmachine | tee "$results/gcc-target.txt"
# Exercise the actual compiler and assembler before starting the kernel build.
printf 'int a13_baseline_probe(void) { return 0; }\n' | "${prefix}gcc" -x c -c -o "$work/gcc-probe.o" -
"${prefix}objdump" -f "$work/gcc-probe.o" | tee "$results/gcc-probe.txt"
export ARCH=arm64 ANDROID_MAJOR_VERSION=r
export PATH="$work/clang/bin:$work/gcc/bin:$PATH"
args=( -C "$work/kernel" O="$work/out" ARCH=arm64 CC="$cc" CROSS_COMPILE="$prefix" CLANG_TRIPLE=aarch64-linux-gnu- KCFLAGS=-w CONFIG_SECTION_MISMATCH_WARN_ONLY=y )
make "${args[@]}" a13x_defconfig
cp "$work/out/.config" "$results/generated-config.txt"
make "${args[@]}" -j"$(nproc)"
# Preserve build metadata for comparison; no boot.img or flashable output.
make -s "${args[@]}" kernelrelease | tee "$results/kernelrelease.txt"
for f in Module.symvers System.map; do
  if [[ -f "$work/out/$f" ]]; then cp "$work/out/$f" "$results/"; fi
done
find "$work/out/arch/arm64/boot" -maxdepth 1 -type f \( -name Image -o -name Image.gz \) -exec sha256sum {} + > "$results/image-hashes.txt"
test -s "$results/image-hashes.txt"
find "$work/out" -name '*.ko' -printf '%P\n' | sort > "$results/modules.txt"
printf 'Baseline build completed. No installation package created.\n' > "$results/COMPLETE.txt"
