# A13 v0.8 offline preparation (NOT a first-boot release)

Target: SM-A136B, DYK2, working Alpha64 A13 vendor/odm, donor A146PXXUBEYF5 Android 15. No phone connection, flashing, partition table changes, AVB disable flags or SELinux changes. This is an image-building prerequisite, not a bootable AP. The v0.7 build artifact (4) says boot_ready=false, and contains no Image.gz itself. Missing helper 131/132, loader integration, Android 15 framework/vendor adaptation and signing are separate blockers.

## Windows: capacity check first (no partition images written)

Place your own lz4.exe alongside prepare.cmd, or specify --lz4. Python 3.9+ for this stage. The tool accepts the original AP ZIP or TAR.MD5 and validates the LP metadata against the previously scanned donor.

```
prepare.cmd "D:\Firmware\AP_A146PXXUBEYF5.zip" --lz4 "D:\Tools\lz4.exe" --out v08-preflight
```

Expect a capacity deficit: 1,417,674,752 bytes including 64 MiB reserve, when using the exact signed Alpha64 vendor/odm sizes. Do not attempt to flash the original A14 super. The raw system/product/system_ext total 7,357,382,656 bytes. A13 group is 6,773,800,960 bytes. The preflight deliberately returns success after writing the capacity report even if it does not fit.

## Windows: extract selected inputs only (optional; space-consuming)

Supply the exact original working Alpha64 AP TAR (not the outer download ZIP). The known AP SHA256 is a36b5ccc1ba30475654d0855e1b29dcbca3bf67b64aadb53d1940288a15512b7. If you used a different base, do not remove the hash check; a new base inventory is necessary. Allow about 9.2 GB free for the selected images. The original AP or expanded donor super is not copied to disk. The extraction makes a single pass per archive after the metadata read. No donor vendor, ODM, boot, recovery or modem copied. Donor revision and metadata are checked; not a cryptographic authenticity check of the donor archive.

```
prepare.cmd "D:\Firmware\AP_A146PXXUBEYF5.zip" --base-ap "D:\Firmware\A136B_OneUI61_ARM64_Alpha64_EXPERIMENTAL_AP.tar" --extract --out v08-inputs
```

## Linux/WSL2: optional offline EROFS conversion and super assembly

Requires Python 3.11+, a modern Linux kernel with EROFS and working read-only loop mounts, erofs-utils with -Elegacy-compress support, and lpmake/lpunpack/simg2img on PATH for assembly. Use a Linux filesystem with space for output. Windows EROFS dump tools alone cannot preserve Linux filesystem metadata during rebuilding. This stage uses the same legacy compression settings as the Alpha 6 converter, but the One UI 7 donor has not been tested against these settings. It compares contents, mode, owner, xattrs and hardlink topology of mounted source and rebuilt filesystems. It does not claim all timestamp/physical-layout properties are identical. It does not remove apps or security files or guarantee sufficient compression. Mounts are read-only and detached on ordinary failure. The source inputs remain unchanged. This requires administrator privileges on the Linux host, NOT the phone.

```
sudo python3 rebuild_super.py /mnt/d/path/v08-inputs --out /home/user/v08-rebuilt --assemble
```

Without --assemble only the filesystem images and capacity report are created. The assembler checks space before each stage and requires about 20 GiB additional space for full sparse/raw/partition verification. It refuses oversized images. If it fits, it writes super-OFFLINE-NOT-FLASHABLE.sparse.img and verifies logical partition hashes. This is NOT a usable AP and has no regenerated AVB metadata. Do not flash it.

## Kernel repository (separate)

Copy ONLY `kernel-ci-update/.github/workflows/kernel-v07.yml` into the existing A13-R2-Kernel repo at `.github/workflows/kernel-v07.yml` if the current workflow still uses the original v0.7 workflow. The added two steps can instead be appended to a customized workflow. It exports `Image` and `Image.gz` after the existing successful compile and ABI gate. The compile-only kernel is NOT a boot image. No need to rerun solely for this while the verifier and loader remain unfinished.

## Tests

`python -m unittest -v test_builder` passed six local tests covering actual reference capacity, multi-extent nested archive extraction, zero extents, hash rejection and the boot-readiness report. Real donor EROFS conversion, Windows LZ4 streaming in this new extraction path, lpmake assembly, signing and boot have NOT been executed here. The full donor and Alpha64 AP are not available in the authoring environment.
