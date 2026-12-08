# A13 v0.7 eBPF bring-up kit — SM-A136B DYK2 / Alpha 6.6

This is a diagnostic and reviewed-backport build framework, not a completed kernel backport or ROM. It preserves the original v0.6 EROFS workflow and ABI gates. The original source archive is obtained from the existing repository release, not redistributed here. The current phone can remain on working One UI 6.1.

## 1. Windows phone baseline
Extract the ZIP. Connect the authorized phone to the PC with ADB. Run `collect-bpf.cmd`. It records selected properties, configuration, service names and BPF log lines; it then runs a small static ARM64 diagnostic compiled from `probe/bpf_probe.c`. It offers an optional Magisk root run if the normal shell lacks permissions. It only creates anonymous BPF objects, never attaches or pins them, closes every successful descriptor, and removes its temporary executable. It does not change SELinux, the firewall, kernel version, boot image, or filesystems. Review `report/` before sharing it. If the binary cannot execute, report the error and stop.

Interpretation: OK = operation worked for that program/map type in this context. EPERM (1) or EACCES (13) may be policy/permissions or a verifier failure; EINVAL (22) may be an unsupported feature or invalid attributes, not proof alone; ENOSYS (38) may be syscall unavailability or filtering. The verifier log can identify unknown instructions or helpers. Ring buffer test uses a 4096-byte ring, appropriate for the device's expected 4 KiB page size; a larger page size would require adjusting the test. A simple program load is not proof of attach support or full Android compatibility. Root probe is optional and uses existing root access, not a new root method.

## 2. Source inventory (no kernel build required)
Copy the ZIP's files into your existing A13-R2-Kernel GitHub repository, including `.github/workflows/bpf-inventory.yml`. Retain the `samsung-source` release and its original `SM-A136B_14_Opensource.zip` asset. Run Actions > **A13 v0.7 eBPF source inventory**, then download **A13-v07-BPF-source-review**. The workflow verifies the original pinned SHA256, extracts the kernel and reports relevant code. Do not upload private credentials. This is an audit, not a replacement boot image.

## 3. Inspect actual One UI 7 donor, separately from phone
Use the existing A146PXXUBEYF5 Android 15 extracted system directory (not the live system). From this kit run `python scripts/donor-audit.py "C:\path\to\extracted\system" --output donor-bpf.json`. If the loader is inside an APEX, separately extract the tethering APEX payload with your existing firmware extraction tools and run the same command on that directory with a different output name. APEX/CAPEX containers themselves are only inventoried; encrypted/compressed filesystem images are not decoded here. Send the resulting JSON, not proprietary binaries. This finds architecture, fingerprints and visible version-check strings. It does not patch or resign the donor.

## 4. Development gates
AOSP Android 15 r1 netbpfload has a hard 4.19 minimum. A Samsung donor may differ. Do not blindly spoof uname or swap Connectivity libraries between unrelated ROMs; preserve actual networking and SELinux. Inspect the donor and runtime report before choosing compatible source changes. A kernel backport cannot by itself change an explicit userspace minimum-version check. Test missing features individually, then verify required maps, loader success, vendor modules, storage, Wi-Fi, mobile data and boot stability.

The optional reviewed patch series importer in `scripts/apply-reviewed-series.py` accepts only explicit checksummed, provenance-tagged patches applied cleanly to the extracted Samsung tree. See `patches/README.md`. No actual series is supplied. The existing local build script accepts `A13_BPF_REVIEWED_SERIES=1` for a reviewed series, keeping its original ABI and config gates. Its default path is still the v0.6 build. Do not flash a raw Image or an unreviewed candidate. Any distributed modified kernel needs complete corresponding source, build configuration and patches.

## References
- AOSP Android 15 loader: https://android.googlesource.com/platform/packages/modules/Connectivity/+/refs/tags/android-15.0.0_r1/netbpfload/NetBpfLoad.cpp
- Original source release: https://github.com/larpmaster95/A13-R2-Kernel/releases/tag/samsung-source
- Community userspace patch (not adopted): https://github.com/pissarro-porters/bpfloader-pach
- AOSP Android common kernels: https://source.android.com/docs/core/architecture/kernel/android-common

Local validation: compiled static ARM64 ELF, checked architecture and absence of interpreter, synthetic source/donor scanner checks, syntax checks and archive integrity. No actual Samsung source download, CI run, donor firmware inspection, phone execution or boot test was possible here. The probe is not a kernel patch.
