#!/usr/bin/env bash
# Unified experimental source integration. No boot image or firmware installation.
set -euo pipefail
root="$(pwd)"
archive="$(realpath "${1:?Supply Samsung source zip}")"
work="$root/work"
results="$root/results"
mkdir -p "$results" "$work"
exec > >(tee "$results/build.log") 2>&1
trap 'code=$?; echo "Exit status: $code"; exit "$code"' EXIT
printf '%s  %s\n' 131d4172f6bbefff682003d40567afa964e58ddf1667fec40373d365eacbbea6 "$archive" | sha256sum -c -
test ! -e "$work/kernel" || { echo "Use a clean work directory"; exit 2; }
mkdir -p "$work/kernel" "$work/clang" "$work/out"
unzip -p "$archive" Kernel.tar.gz | tar -xzf - -C "$work/kernel"
chmod -R u+rwX "$work/kernel"
test -f "$work/kernel/arch/arm64/configs/a13x_defconfig"
head -n 6 "$work/kernel/Makefile" | tee "$results/source-version.txt"
cp "$work/kernel/arch/arm64/configs/a13x_defconfig" "$results/source-defconfig.txt"
python3 "$root/scripts/apply-targeted-ringbuf.py" --kernel "$work/kernel" --results "$results"
python3 "$root/scripts/apply-cgroup-query.py" --kernel "$work/kernel" --results "$results"
python3 "$root/tests/test_reference_model.py" "$work/kernel" | tee "$results/reference-host-tests.txt"
python3 "$root/tests/test_query_wire.py" "$work/kernel" | tee "$results/query-host-tests.txt"
python3 "$root/loader/check_kernel_prerequisites.py" "$work/kernel" --output "$results/android15-prerequisites.json"
aarch64-linux-gnu-g++ -std=c++17 -Wall -Wextra -Werror -static -O2 "$root/loader/a13_network_preflight.cpp" -o "$results/a13-network-preflight-arm64"
aarch64-linux-gnu-gcc -Wall -Wextra -Werror -static -O2 "$root/tests/ringbuf_verifier_test.c" -o "$results/ringbuf-verifier-test-arm64"

# Toolchain versions from the Samsung archive's build script. Official AOSP branches.
cache="${HOME}/.cache/a13-toolchain"
mkdir -p "$cache"
clang_revision=8d2790a4af12c1c04e7a86e77d58995070e20cc8
archive_clang="$cache/clang-r383902-${clang_revision}.tar.gz"
clang_url="https://android.googlesource.com/platform/prebuilts/clang/host/linux-x86/+archive/${clang_revision}/clang-r383902.tar.gz"
# The Gitiles gzip/tar bytes are not the pinned object. Check the entire
# extracted tree (contents, symlinks and executable modes) before execution.
verify_archive() {
  local candidate="$1"
  rm -rf "$work/clang"
  mkdir -p "$work/clang"
  tar -xzf "$candidate" --no-same-owner --same-permissions -C "$work/clang" || return 1
  python3 "$root/scripts/verify-clang-tree.py" "$work/clang" || return 1
}
verified=0
if [[ -f "$archive_clang" ]]; then
  if verify_archive "$archive_clang"; then
    verified=1
  else
    echo 'Cached compiler failed verification; removing it.'
    rm -f "$archive_clang"
  fi
fi
if [[ "$verified" == 0 ]]; then
  rm -f "$archive_clang.partial"
  curl --fail --location --retry 3 --retry-all-errors --connect-timeout 30 "$clang_url" -o "$archive_clang.partial"
  if ! verify_archive "$archive_clang.partial"; then
    rm -f "$archive_clang.partial"
    echo 'STOP: downloaded compiler archive failed immutable tree verification.'
    exit 1
  fi
  mv "$archive_clang.partial" "$archive_clang"
fi
printf '%s\n' "$clang_revision" > "$results/clang-source-revision.txt"
python3 "$root/scripts/verify-clang-tree.py" "$work/clang" > "$results/clang-tree-verification.txt"
# Use Ubuntu's matched ARM64 cross GCC/binutils for ancillary tools.
# Clang is still Samsung's specified compiler; no source/config changes.
# A private tool directory prevents Clang's external assembler search from
# falling back to the x86 host assembler.
sha256sum "$archive_clang" > "$results/clang-archive-sha256.txt"
cc="$work/clang/bin/clang"
"$cc" --version | tee "$results/clang-version.txt"
shim="$work/cross-bin"
mkdir -p "$shim"
for tool in gcc as ld ar nm strip objcopy objdump readelf elfedit ranlib size strings; do
  real="$(command -v "aarch64-linux-gnu-$tool")"
  test -x "$real"
  ln -sfn "$real" "$shim/aarch64-linux-gnu-$tool"
  ln -sfn "$real" "$shim/aarch64-unknown-linux-gnu-$tool"
  ln -sfn "$real" "$shim/$tool"
done
prefix="$shim/aarch64-linux-gnu-"
# Do not prepend the unqualified shim tools to PATH: host compilation must
# keep using the native x86 assembler/linker.
export PATH="$work/clang/bin:$PATH"
"${prefix}gcc" --version > "$results/gcc-version.txt"
"${prefix}as" --version | tee "$results/as-version.txt"
"${prefix}ld" --version > "$results/ld-version.txt"
ls -l "$shim" > "$results/cross-bin-list.txt"
# Match Samsung's Kbuild Clang flags, including external assembler.
probe_flags=( --target=aarch64-linux-gnu --prefix="$shim/" --gcc-toolchain=/usr -no-integrated-as -Werror=unknown-warning-option -ffreestanding -fno-pic -fstack-protector-strong )
cat > "$work/stack-probe.c" <<'EOF'
int probe(int n) { volatile char buf[32]; buf[0] = n; return buf[0]; }
EOF
"$cc" "${probe_flags[@]}" -v -c "$work/stack-probe.c" -o "$work/stack-probe.o" 2>&1 | tee "$results/clang-stack-probe.txt"
"${prefix}readelf" -h "$work/stack-probe.o" | tee "$results/clang-probe-elf.txt"
grep -q AArch64 "$results/clang-probe-elf.txt"
"${prefix}nm" "$work/stack-probe.o" | tee "$results/clang-probe-symbols.txt"
grep -q '__stack_chk_fail' "$results/clang-probe-symbols.txt"
printf '.text\n.inst 0xd503201f\n' | "$cc" "${probe_flags[@]}" -x assembler -c -o "$work/asm-probe.o" -
"${prefix}readelf" -h "$work/asm-probe.o" | tee "$results/asm-probe-elf.txt"
grep -q AArch64 "$results/asm-probe-elf.txt"
export ARCH=arm64 ANDROID_MAJOR_VERSION=r
args=( LOCALVERSION=-28583815 -C "$work/kernel" O="$work/out" ARCH=arm64 CC="$cc" CROSS_COMPILE="$prefix" CLANG_TRIPLE=aarch64-linux-gnu- GCC_TOOLCHAIN_DIR="$shim/" GCC_TOOLCHAIN=/usr KCFLAGS=-w CONFIG_SECTION_MISMATCH_WARN_ONLY=y )
# Inventory BPF implementation without altering source.
python3 "$root/scripts/next-audit.py" source --kernel "$work/kernel" --output "$results"
# Inspect source availability before Kconfig reconciliation. No certificate substitution.
{
  echo '=== FIVE / PROCA Kconfig declarations ==='
  grep -R -n -E '^[[:space:]]*(menu)?config (FIVE|PROCA)([[:space:]_]|$)' "$work/kernel/security" --include='Kconfig*' || true
  echo '=== Named certificate files present in source ==='
  find "$work/kernel" -type f \( -name 'x509_five_user.der' -o -name 'x509_proca_eng.der' -o -name 'x509_proca_user.der' \) -print
  echo '=== Source version variables ==='
  grep -nE '^(VERSION|PATCHLEVEL|SUBLEVEL|EXTRAVERSION)[[:space:]]*=' "$work/kernel/Makefile" || true
} > "$results/source-integrity-audit.txt"
# Use the actual running stock config, not the source defconfig.
cp "$root/reference/stock.config" "$work/out/.config"
test -f "$work/kernel/fs/erofs/Kconfig"
cp "$work/kernel/fs/erofs/Kconfig" "$results/erofs-Kconfig.txt"
cp "$work/kernel/fs/erofs/Makefile" "$results/erofs-Makefile.txt"
# Enable built-in EROFS and its compression/xattr features if present.
config_tool="$work/kernel/scripts/config"
bash "$config_tool" --file "$work/out/.config" --enable EROFS_FS
for symbol in EROFS_FS_ZIP EROFS_FS_XATTR; do
  if grep -Eq "^[[:space:]]*config $symbol([[:space:]]|$)" "$results/erofs-Kconfig.txt"; then
    bash "$config_tool" --file "$work/out/.config" --enable "$symbol"
  fi
done
cp "$work/out/.config" "$results/requested-config.txt"
make "${args[@]}" olddefconfig
cp "$work/out/.config" "$results/generated-config.txt"
python3 "$root/scripts/erofs-audit.py" config --root "$root" --results "$results" --actual "$work/out/.config" --label generated
grep -qx CONFIG_CC_STACKPROTECTOR_STRONG=y "$work/out/.config"
make "${args[@]}" V=1 -j2 prepare
make "${args[@]}" -j"$(nproc)"
cp "$work/out/.config" "$results/final-config.txt"
python3 "$root/scripts/erofs-audit.py" config --root "$root" --results "$results" --actual "$work/out/.config" --label final
# Preserve build metadata for comparison; no boot.img or flashable output.
make -s "${args[@]}" kernelrelease | tee "$results/kernelrelease.txt"
for f in Module.symvers System.map; do
  if [[ -f "$work/out/$f" ]]; then cp "$work/out/$f" "$results/"; fi
done
test -s "$results/Module.symvers"
python3 "$root/scripts/audit.py" abi --reference "$root/reference/abi.json" --symvers "$results/Module.symvers" --release "$results/kernelrelease.txt" --output "$results"
python3 "$root/scripts/erofs-audit.py" abi --root "$root" --results "$results"
find "$work/out/arch/arm64/boot" -maxdepth 1 -type f \( -name Image -o -name Image.gz \) -exec sha256sum {} + > "$results/image-hashes.txt"
test -s "$results/image-hashes.txt"
find "$work/out" -name '*.ko' -printf '%P\n' | sort > "$results/modules.txt"
printf 'v0.8 restricted reference candidate compiled and passed existing static config/ABI gates. Runtime verifier and Android 15 compatibility NOT validated. No installation package created.\n' > "$results/COMPLETE.txt"
