---
name: android-sms-hash
description: >-
  Computes the 11-character Android SMS Retriever API app hash from a Google Play
  App Signing certificate (.der, .pem, .crt, .cer), keystore (.jks, .keystore,
  .p12, .pfx), debug keystore, signed APK/AAB, or hex-encoded DER certificate.
  Use when a user asks to generate, extract, verify, or troubleshoot an Android
  SMS Retriever / OTP auto-fill hash code.
license: MIT
compatibility: Requires Python 3.8+ (zero external packages). Keystore, debug, and v1/AAB extraction additionally require JDK keytool on PATH.
metadata:
  version: "1.0.0"
  category: android
---

# Android SMS Retriever Hash Extractor

Extracts the 11-character app signature hash required by Google's Android SMS Retriever API so Android apps can automatically read OTP/verification SMS messages without requesting SMS permissions.

## Quick Decision Matrix

Use [extract_sms_hash.py](./scripts/extract_sms_hash.py) as the primary tool (use `python3` on macOS/Linux, `python` on Windows).

| Artifact the user has | Command |
| :--- | :--- |
| Play Console `.der` (or `.pem`/`.crt`/`.cer`) | `python3 scripts/extract_sms_hash.py --package com.example.app --cert deployment_cert.der` |
| Release keystore (`.jks`/`.keystore`/`.p12`/`.pfx`) | `python3 scripts/extract_sms_hash.py --package com.example.app --keystore release.jks --alias mykey --storepass-env KEYSTORE_PASSWORD` |
| Local debug build | `python3 scripts/extract_sms_hash.py --package com.example.app.debug --debug` |
| Signed `.apk` or `.aab` | `python3 scripts/extract_sms_hash.py --package com.example.app --apk app-release.apk` |
| Hex-encoded DER certificate | `python3 scripts/extract_sms_hash.py --package com.example.app --cert-hex "3082..."` |

For Bash-only environments without Python, [extract_sms_hash.sh](./scripts/extract_sms_hash.sh) supports `--cert`, `--keystore`, and `--debug`.

## Workflow

1. **Confirm the exact `applicationId` (package name)** for the target build flavor (for example, `com.example.app.debug` for debug builds with `applicationIdSuffix ".debug"`).
2. **Choose the right signing certificate** — hash Play Console's **App signing key certificate** (`deployment_cert.der`) directly for Play Store releases; do **not** convert `.der` into a temporary `.jks` keystore.
3. **Run the script**:
   - Add `--quiet` to print only the 11-character hash.
   - Add `--json` for structured output (`package`, `results[].alias`, `results[].cert_sha256_fingerprint`, `results[].sms_hash`).
   - Add `--verbose` to inspect intermediate SHA-256 and Base64 values.
   - Omit `--alias` on a keystore if the user doesn't know it; the script lists every alias with its hash.
4. **Verify before reporting**:
   - Confirm the returned hash is exactly **11 characters**.
   - Cross-check the printed `Cert SHA-256` fingerprint against Google Play Console (or `keytool`) to ensure the right key was hashed.
   - Provide the SMS payload format: `<#> Your verification code is: 123456\n<HASH>` (must be 140 bytes or fewer).

## Security Rules

- **Never** echo, print, or commit keystore passwords. Prefer `--storepass-env <VAR>` or interactive terminal prompts over inline `--storepass`.
- **Never** commit `.jks`, `.keystore`, `.p12`, `.pfx`, `.der`, `.pem`, `.apk`, or `.aab` files to version control.

## Reference

See [play-signing-and-troubleshooting.md](./references/play-signing-and-troubleshooting.md) for:
- Finding the right certificate in Google Play Console (App Signing key vs Upload key)
- Full SMS Retriever API hash algorithm specification
- SMS message formatting rules and limits
- Troubleshooting common failures (mismatched hashes, chain certs, Windows `python` vs `python3`, missing `keytool`)
