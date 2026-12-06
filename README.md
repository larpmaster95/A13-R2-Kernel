# A13 R2 kernel baseline v0.4 — diagnostic only

For SM-A136B, the retained A136BXXSDDYK2 Android 14 vendor/kernel beneath the Android 12 One UI 4.1 hybrid, on the path to One UI 7 Alpha 3. Not a firmware or installation package.

## Update your existing GitHub repository
1. Extract this bundle and replace/add its files in the existing v0.3 repository, including `.github/workflows/kernel-baseline.yml`, `scripts/`, and `reference/`. Keep your existing `samsung-source` release and its original `SM-A136B_14_Opensource.zip` asset unchanged. The existing SHA-256 check is retained.
2. Commit and push. In Actions select **A13 R2 kernel baseline v0.4 (not flashable)** and Run workflow on the branch containing the new files.
3. Download **A13-baseline-v04-diagnostics** even if the job fails. Send the artifact. No further firmware download, root access or ADB extraction is required.

## Experiment design
- Keep the v0.3 proven compiler/assembler setup and Android major version setting (`r`) unchanged to isolate configuration changes. Whether the source requires another Android major version or proprietary build inputs is not established.
- Start from the actual running device configuration in `reference/stock.config`; run `olddefconfig`. Compare with stock and with v0.3, and stop on any remaining difference rather than forcing Kconfig values. Repeat the check after the build.
- Inspect FIVE/PROCA Kconfig declarations and the presence of named certificate files. A missing certificate or source file may block compilation; do not substitute certificates or disable security components to obtain a green build. No private keys are included.
- Compare generated `Module.symvers` with stock module import CRCs. The reference contains only metadata, CRCs, module hashes, and the relevant v0.3 exports, not stock .ko binaries or firmware. All 74 external references were checked against absolute `__crc_*` symbols and corresponding exported symbols in the original modules. No unresolved versioned references in v0.3; 404 kernel CRC mismatches (241 unique symbols), 607 kernel CRC matches, 74 external CRC matches.
- Record the generated release rather than fabricating the Samsung production suffix. The expected stock release is `4.14.186-28583815`; v0.3 generated `4.14.186`. A release match alone would not establish compatibility.
- No BPF, source, security policy, signature, or CRC modifications. No boot image or flashable package generated. Kernel images are hashed, not uploaded.

## Key results
- `source-integrity-audit.txt`: available Kconfig declarations and certificate filenames (presence only, not validation).
- `requested-config.txt`, `generated-config.txt`, `config-diff.json`: configuration reconciliation before compile.
- `final-config.txt`, `final-config-diff.json`: configuration after compile, if reached.
- `abi-summary.json`, `abi-symbols.csv`: per-driver and total CRC results, including v0.3 comparison and kernel release check, if compilation succeeds.
- `build.log`: failure or completion details. `Module.symvers`, `System.map`, `kernelrelease.txt`, and image hashes on successful build.

Local checks: shell syntax, workflow YAML parsing, config audit (19 differences on v0.3; zero on identical config), ABI audit against actual v0.3 data. Hosted compilation has not been performed. Passing these diagnostics does not establish runtime ABI, Android 15, boot, signing, or security compatibility. Do not flash.
