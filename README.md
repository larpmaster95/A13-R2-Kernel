# A13 ARM64 EROFS v0.6 diagnostic

Use the existing v0.5 GitHub repository and unchanged samsung-source release asset. Replace the files including .github, then run **A13 ARM64 EROFS v0.6 (diagnostic only)**. Download A13-erofs-v06-diagnostics even if the job fails.

The Android 14 Samsung Shell APEX has an EROFS payload using LZ4_0PADDING. Stock kernel config has EROFS disabled. This build attempts to enable EROFS built-in, plus compression and xattrs when the source declares those switches. It preserves the stock config otherwise, and stops on non-EROFS config deltas. Existing exports and all 1085 original module CRC references must remain compatible; new exports are reported but allowed. A source tree lacking EROFS fails rather than importing an arbitrary backport.

No APEX modification, security setting changes, boot image creation or phone installation. This does not prove EROFS format support, runtime stability, or that the APEX causes the Zygote exit. Hosted build untested.
