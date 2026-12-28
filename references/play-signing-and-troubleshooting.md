# Play App Signing, Algorithm Spec & Troubleshooting

## 1. Choosing the Right Certificate

Android SMS Retriever verifies the app's **actual signing certificate on the user's device**, which differs by distribution channel:

| Build / Distribution | Certificate to Hash | Where to Get It |
| :--- | :--- | :--- |
| **Google Play Store (Play App Signing)** | App signing key certificate (`deployment_cert.der`) | Play Console → *Setup* / *Test and release* → *App integrity* → *App signing* → **App signing key certificate** → Download |
| **Local / sideloaded release APK** | Upload key / release keystore | Your `.jks`, `.keystore`, or `.p12` file, or directly from the signed `.apk` |
| **Local debug build** | Android debug key | `~/.android/debug.keystore` (`--debug`, alias `androiddebugkey`, password `android`) |

> If your app uses **Play App Signing**, hashing your upload key will produce a hash that works for sideloaded release APKs but **fails** for builds installed from Google Play.

## 2. Hash Algorithm Specification

Given:
- `package_name`: exact Android `applicationId` (UTF-8)
- `cert_der`: raw DER-encoded bytes of the **leaf** X.509 signing certificate

Steps:
1. Lowercase hex-encode `cert_der` → `cert_hex`.
2. Concatenate with a single ASCII space: `payload = f"{package_name} {cert_hex}".encode("utf-8")`.
3. Compute `digest = SHA-256(payload)` (32 bytes).
4. Take the first 9 bytes (72 bits): `truncated = digest[:9]`.
5. Base64-encode `truncated` (12 ASCII characters, no `=` padding since 9 is divisible by 3).
6. Keep the first 11 characters: `sms_hash = base64(truncated)[:11]`.

The script also prints the certificate's own SHA-256 fingerprint (`AA:BB:CC:...`) so you can verify it directly against Google Play Console's **SHA-256 certificate fingerprint** field.

## 3. SMS Message Format Rules

For the Android SMS Retriever API to detect a message automatically:
- Must be **140 bytes or fewer** (UTF-8 / GSM-7).
- Must begin with `<#>` (recommended prefix).
- Must contain a one-time code for the user.
- Must **end** with the 11-character app hash string (separated by a newline or space).

Example:
```text
<#> Your verification code is: 123456
FA+9qCX9VSu
```

Note: SMS Retriever waits up to 5 minutes for a single matching SMS.

## 4. Common Pitfalls & Fixes

### Play App Signing vs Upload Key mismatch
- Symptoms: Hash works on locally installed release builds but fails on Play Store / internal testing tracks.
- Fix: Download **App signing key certificate** (`deployment_cert.der`) from Play Console and pass it directly with `--cert`.

### Wrong `applicationId` (flavors / debug suffix)
- Symptoms: Hash doesn't match even with the right keystore.
- Fix: Check `build.gradle` / `build.gradle.kts` for `applicationIdSuffix` (e.g. `.debug`, `.staging`) or product flavor overrides and pass the **merged** `applicationId` to `--package`.

### Certificate chain concatenation bug (older scripts)
- Symptoms: Legacy shell scripts concatenate all `-----BEGIN CERTIFICATE-----` blocks returned by `keytool -list -rfc`, producing a wrong hash for keystores containing intermediate/root CA certs or multiple aliases.
- Fix: Both `extract_sms_hash.py` and `extract_sms_hash.sh` extract **only the first (leaf) certificate** per alias.

### Windows `python3` not found
- Fix: On Windows, invoke `python scripts/extract_sms_hash.py ...` instead of `python3`.

### `keytool` not found
- Needed only for `--keystore`, `--debug`, and v1-only `.apk`/`.aab` fallbacks (not needed for `--cert`, `--cert-hex`, or APK Signing Block v2/v3 `.apk` files).
- Fix: Install a JDK (e.g., Android Studio's bundled JBR or Temurin) and add its `bin/` directory to `PATH`.

### Legacy `.der` → `.jks` conversion (rarely needed)
You do **not** need to convert `.der` files to extract the hash — use `--cert deployment_cert.der` directly. If you ever need a `.jks` copy for another tool:
```bash
keytool -importcert -alias app-signing -file deployment_cert.der -keystore app-signing.jks
```
