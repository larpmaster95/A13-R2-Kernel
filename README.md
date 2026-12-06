# A13 R2 kernel baseline v0.1

Build the original SM-A136B Android 14 kernel before attempting compatibility changes. The supplied archive declares 4.14.186 and a13x_defconfig. This is a build-only experiment, not firmware. No BPF or SELinux modifications, boot image packing, or flashing.

## GitHub setup (Windows-friendly)
1. Create a repository (private is fine). Upload the contents of this bundle, retaining `.github/workflows/kernel-baseline.yml` and `scripts/build-baseline.sh` paths. A Git client or GitHub Desktop can help preserve dot directories. Do not commit the 242 MiB Samsung ZIP into normal Git history.
2. In Releases, create and publish a release with tag `samsung-source`. Attach your existing `SM-A136B_14_Opensource.zip` unchanged as a release asset. The workflow checks the exact SHA256. Do not attach logs or personal device data.
3. Open Actions > A13 kernel baseline (not flashable) > Run workflow. GitHub downloads toolchains on the runner, not on your SSD. GitHub Actions usage limits may apply.
4. Download the A13-baseline-diagnostics artifact, even on failure. It contains build.log and available config/build metadata. If there is no artifact, copy the failed step's log. Send the relevant error or diagnostics ZIP.

## Limits
The workflow is syntax-checked, not run on GitHub. Ubuntu 22.04 host and official Android 11 branch toolchain URLs are selected to follow Samsung's README. Download availability, host dependencies, source buildability, and exact production kernel/module ABI are not yet verified. The script intentionally stops if Samsung's stated compiler prefix is absent. No kernel image is included in the artifact; this stage tests source compilation only. Building the baseline will NOT solve Android 15's minimum kernel requirement. Next stage: compare generated config and ABI against the running stock kernel, identify and test genuine missing BPF capabilities, and determine the supported Android userspace integration path. Alpha 2 SELinux strict validation remains unresolved.

## v0.2 toolchain correction
Pinned AOSP GCC 4.9 revision `6ca6746f5fafd7d1b162451dce2ae40741529e9e`, whose published bin listing contains the androidkernel GCC aliases. This is an AOSP reference toolchain, not a verified byte-identical Samsung compiler. Added executable checks and an actual cross-compiler probe. Full hosted build not yet tested. Existing samsung-source release is unchanged.
