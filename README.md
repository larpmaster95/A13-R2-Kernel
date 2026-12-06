# A13 R2 kernel baseline v0.5 — diagnostic only

v0.4 completed with 4,967/4,967 stock configuration entries matching,
1,011/1,011 kernel CRC references matching and 74/74 original external
module references matching. No runtime or boot test has occurred.

## Run
Replace files in the existing builder repository (including hidden .github).
Keep the samsung-source release asset unchanged.
Run **A13 R2 kernel baseline v0.5 (not flashable)** in GitHub Actions.
Download **A13-baseline-v05-diagnostics** even if the workflow fails.

## Controlled change
Supply Kbuild LOCALVERSION=-28583815 consistently, to reproduce the expected
kernel release while keeping the original stock config and v0.4 toolchain.
This suffix is not a claim of production identity, Samsung signing or trust.
No CRC changes, module loading overrides, security changes, source patches,
or flashable images are included. Keep the current running kernel.

The regression gate requires exact equality of v0.4 and v0.5 exported CRCs
and providers, matching release, and 1085 verified stock references. The
previous config checks remain strict. Failure produces reports rather than
silently fixing mismatches. A passing gate is only static evidence.

## Android 15 preparation
The BPF source inventory identifies ring buffer map/helper tokens, verifier
reference-tracking tokens, helper dispatch and map mmap tokens. Counts and
source locations are evidence for follow-up, not proof of runtime support.
Selected public Samsung source files are copied into diagnostics for review.
No ring buffer implementation is backported in this build. The actual donor
networking APEX and its BPF objects must be analyzed to determine requirements.

## Results
- v04-regression.json: export CRC/provider and release comparison
- bpf-source-inventory.json: source locations
- bpf-source/: selected source files
- all previous config, ABI, and build diagnostics

Local checks: bash syntax, regression comparison using actual v0.4 exports
with simulated aligned release metadata, and synthetic source inventory.
Hosted compilation is untested. Do not flash.
