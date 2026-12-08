#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
clang --target=aarch64-linux-gnu -fuse-ld=lld -Os -ffreestanding -fno-builtin -fno-stack-protector -nostdlib -static -Wl,-e,_start -Wl,--build-id=none -o a13-bpf-probe bpf_probe.c
readelf -h a13-bpf-probe | grep -q AArch64
if readelf -l a13-bpf-probe | grep -q INTERP; then exit 1; fi
