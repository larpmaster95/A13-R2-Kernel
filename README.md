# A13 R2 kernel baseline v0.3

Build the original SM-A136B Android 14 kernel before attempting compatibility changes. The supplied archive declares 4.14.186 and a13x_defconfig. This is a build-only experiment, not firmware. No BPF or SELinux modifications, boot image packing, or flashing.

## GitHub setup (Windows-friendly)
1. Create a repository (private is fine). Upload the contents of this bundle, retaining `.github/workflows/kernel-baseline.yml` and `scripts/build-baseline.sh` paths. A Git client or GitHub Desktop can help preserve dot directories. Do not commit the 242 MiB Samsung ZIP into normal Git history.
2. In Releases, create and publish a release with tag `samsung-source`. Attach your existing `SM-A136B_14_Opensource.zip` unchanged as a release asset. The workflow checks the exact SHA256. Do not attach logs or personal device data.
3. Open Actions > A13 kernel baseline (not flashable) > Run workflow. GitHub downloads toolchains on the runner, not on your SSD. GitHub Actions usage limits may apply.
4. Download the A13-baseline-diagnostics artifact, even on failure. It contains build.log and available config/build metadata. If there is no artifact, copy the failed step's log. Send the relevant error or diagnostics ZIP.

## v0.3 changes and limits
The v0.2 historical GCC probe succeeded, but Kbuild's actual Clang/external assembler probe failed. The likely cause is wrong assembler selection or old binutils. This build uses Ubuntu's matched AArch64 GNU tools with an explicit private assembler search directory, retaining Clang r383902 and the original Samsung source and defconfig. It verifies actual AArch64 Clang output, stack protector instrumentation and .inst assembly before Kbuild; runs verbose prepare before the full build. No stack protection, BPF, SELinux, or source changes. The ancillary toolchain differs from Samsung's original, so ABI compatibility remains unverified. Shell/YAML checked locally; actual hosted build not tested. No flashable image produced. Existing samsung-source release unchanged. If the build fails, send build.log plus clang-stack-probe.txt and as-version.txt from the diagnostics artifact. Alpha 2 policy validation remains unresolved.
