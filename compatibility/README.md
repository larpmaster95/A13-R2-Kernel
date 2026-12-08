# Unified v0.7 source integration (experimental)

`import-v07.py` imports a scoped, real Linux 4.14 BPF source delta from
PhoenixKernel/linux (android-4.14-phoenix) relative to Linux stable v4.14.186.
The branch is a candidate, not a known A136B-compatible backport. It is resolved to
an exact commit and reported on the runner. The scoped snapshot diff may omit
necessary dependencies and contain stable changes not related to BPF. Conflicts
are **not** automatically resolved. The original Samsung tree is authoritative.
An engineer can instead supply `compatibility/reviewed.patch`, a complete reviewed
patch for the exact Samsung base. Only permitted BPF/network/JIT paths are accepted.

The gate requires ring buffer allocation/registration/build, mmap infrastructure,
reference-tracking tokens and exact ringbuf helper numbers. These are static
checks, not proof of verifier safety. The existing EROFS/ABI checks are unchanged.
A successful build is still offline-only, not a flashable or validated boot image.
Kernel release and vendor CRCs are never forged. No SELinux policy is changed.

## Loader source experiment

Reference: AOSP Connectivity `android-15.0.0_r1`, `netbpfload/NetBpfLoad.cpp`.
Use `python3 scripts/prepare-loader-v07.py /path/to/NetBpfLoad.cpp out-loader`.
The script emits modified **source**, not an APEX or binary. The standard
version requirement remains active unless an AOSP developer explicitly defines
`A13_V07_EXPERIMENTAL_LOADER` in the matching loader build. In that experimental
build, the exception only applies to arm64 userspace, exact A13 kernel release,
4 KiB pages, and actual anonymous ringbuf map mmap and reserve/submit program-load
success. The rest of the original loader, including normal ELF load failures,
remains unchanged. The probe never attaches or executes BPF. It is not a complete
feature or security test. An actual matching AOSP/Samsung APEX build and signing
strategy, donor ABI review, policy review, runtime verifier selftests, networking
and hardware tests remain required. Do not install this source experiment.

Sources:
- https://github.com/PhoenixKernel/linux/tree/android-4.14-phoenix
- https://github.com/gregkh/linux/tree/v4.14.186
- https://android.googlesource.com/platform/packages/modules/Connectivity/+/refs/tags/android-15.0.0_r1/netbpfload/NetBpfLoad.cpp
