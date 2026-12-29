# Android SMS Retriever Hash Extractor (`android-sms-hash`)

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![Python 3.8+](https://img.shields.io/badge/Python-3.8%2B-3776AB?logo=python&logoColor=white)](./scripts/extract_sms_hash.py)
[![Dependencies: Zero](https://img.shields.io/badge/Dependencies-Zero-brightgreen.svg)](#why-use-this-tool)
[![Agent Skill](https://img.shields.io/badge/Agent%20Skill-SKILL.md-6f42c1.svg)](#install-as-an-ai-agent-skill)

Extract the **11-character Android SMS Retriever API app hash** for **OTP auto-fetch / auto-fill** directly from **Google Play App Signing certificates (`deployment_cert.der`)**, **release/debug keystores (`.jks`, `.keystore`, `.p12`, `.pfx`, `.bks`)**, or **signed `.apk` / `.aab` files** — as both a zero-dependency cross-platform **CLI tool** (Windows, macOS, Linux) and an open-source **AI Agent Skill** for Antigravity, Claude Code, OpenAI Codex, and Cursor.

Works with native **Android (Kotlin / Java)**, **Flutter**, **React Native**, **Ionic / Capacitor**, and **Unity** Android apps using Google Play Services SMS Retriever API.

---

## Table of Contents

- [Supported Inputs & Quick Commands](#supported-inputs--quick-commands)
- [Why Use This Tool](#why-use-this-tool)
- [Install as an AI Agent Skill](#install-as-an-ai-agent-skill)
- [How to Use With an AI Coding Agent](#how-to-use-with-an-ai-coding-agent)
- [Standalone CLI Usage (Windows, macOS, Linux)](#standalone-cli-usage-windows-macos-linux)
- [Google Play App Signing vs. Upload Key](#google-play-app-signing-vs-upload-key)
- [SMS Message Format & Hash Algorithm](#sms-message-format--hash-algorithm)
- [Frequently Asked Questions (FAQ)](#frequently-asked-questions-faq)
- [Security](#security)
- [Running Tests](#running-tests)
- [License](#license)

---

## Supported Inputs & Quick Commands

Use `python3` on macOS/Linux and `python` on Windows.

| Signing Artifact | Supported Formats | Command |
| :--- | :--- | :--- |
| **Google Play App Signing certificate** | `.der`, `.pem`, `.crt`, `.cer` | `python3 scripts/extract_sms_hash.py --package com.example.app --cert deployment_cert.der` |
| **Release keystore** | `.jks`, `.keystore`, `.p12`, `.pfx`, `.bks` | `python3 scripts/extract_sms_hash.py --package com.example.app --keystore release.jks --alias mykey --storepass-env KEYSTORE_PASSWORD` |
| **Local Android debug build** | `~/.android/debug.keystore` | `python3 scripts/extract_sms_hash.py --package com.example.app.debug --debug` |
| **Signed APK or App Bundle** | `.apk` (v1/v2/v3), `.aab` | `python3 scripts/extract_sms_hash.py --package com.example.app --apk app-release.apk` |
| **Raw hex-encoded DER cert** | Hex string (`3082...`) | `python3 scripts/extract_sms_hash.py --package com.example.app --cert-hex "3082..."` |

---

## Why Use This Tool

- **No `.der` → `.jks` conversion required**: Hash Google Play Console's `deployment_cert.der` (or `.pem`/`.crt`/`.cer`) directly in one command.
- **No `AppSignatureHelper` boilerplate in production code**: Generate hashes locally or in CI/CD without shipping debug helper classes in your APK.
- **Multi-alias & certificate-chain safe**: Legacy Bash snippets concatenate all `BEGIN CERTIFICATE` blocks from `keytool`, producing invalid hashes when a keystore holds multiple aliases or intermediate/root CA certificates. This tool extracts only the **leaf signing certificate** per alias.
- **Pure-Python APK Signing Block v2/v3 parser**: Extracts certificates directly from modern `.apk` files without needing `apksigner` or `keytool`, with automatic `keytool -printcert -jarfile` fallback for v1-signed APKs and `.aab` bundles.
- **Built-in SHA-256 fingerprint verification**: Prints the certificate's `Cert SHA-256` fingerprint alongside the 11-character SMS hash so you can cross-check it against Google Play Console before updating your SMS backend.
- **Zero third-party dependencies & cross-platform**: Runs on Python 3.8+ standard library on Windows, macOS, and Linux, plus includes a POSIX-friendly Bash fallback (`scripts/extract_sms_hash.sh`).
- **CI/CD & automation ready**: Supports `--quiet` (hash-only output), `--json` (structured output), and `--verbose` (intermediate SHA-256/Base64 debug output).

---

## Install as an AI Agent Skill

This repository follows the open **Agent Skills** layout (`SKILL.md` + `scripts/` + `references/`) with skill name `android-sms-hash`.

### Quick Install via `skills` CLI

```bash
npx skills add AwaisQazii/android-otp-hash-extractor
```

### Manual Install (`git clone`)

| AI Coding Agent | Global Skills Path | Project-Local Path |
| :--- | :--- | :--- |
| **Antigravity** | `~/.gemini/config/skills/android-sms-hash` | `.agents/skills/android-sms-hash` |
| **Claude Code** | `~/.claude/skills/android-sms-hash` | `.claude/skills/android-sms-hash` |
| **OpenAI Codex** | `~/.agents/skills/android-sms-hash` | `.agents/skills/android-sms-hash` |
| **Cursor** | `~/.cursor/skills/android-sms-hash` | `.cursor/skills/android-sms-hash` |

```bash
# Antigravity (global)
git clone https://github.com/AwaisQazii/android-otp-hash-extractor.git ~/.gemini/config/skills/android-sms-hash

# Claude Code (global)
git clone https://github.com/AwaisQazii/android-otp-hash-extractor.git ~/.claude/skills/android-sms-hash

# OpenAI Codex (global)
git clone https://github.com/AwaisQazii/android-otp-hash-extractor.git ~/.agents/skills/android-sms-hash

# Cursor (global)
git clone https://github.com/AwaisQazii/android-otp-hash-extractor.git ~/.cursor/skills/android-sms-hash

# Project-local (Antigravity / Codex)
git clone https://github.com/AwaisQazii/android-otp-hash-extractor.git .agents/skills/android-sms-hash
```

---

## How to Use With an AI Coding Agent

1. **Get your signing artifact**:
   - For Google Play Store releases: open **Play Console → App integrity → App signing → App signing key certificate → Download `deployment_cert.der`**.
   - Or use your local `.jks` / `.keystore` / `.p12`, `~/.android/debug.keystore`, or signed `.apk` / `.aab`.
2. **Ask your agent naturally**, for example:
   - *"Extract the Android SMS Retriever hash for package `com.example.app` using `deployment_cert.der`."*
   - *"Generate the OTP auto-fill SMS hash for my debug build `com.example.app.debug`."*
   - *"Get the 11-character SMS Retriever hash for `com.example.app` from `app-release.apk`."*
3. **Verify the fingerprint**: Cross-check the printed `Cert SHA-256` against **App signing key certificate → SHA-256 certificate fingerprint** in Google Play Console.
4. **Update your backend OTP SMS template**:
   ```text
   <#> Your verification code is: 123456
   FA+9qCX9VSu
   ```

---

## Standalone CLI Usage (Windows, macOS, Linux)

### Extract From Google Play App Signing Certificate (`deployment_cert.der`)

```bash
# macOS / Linux
python3 scripts/extract_sms_hash.py --package com.example.app --cert deployment_cert.der

# Windows (PowerShell / CMD)
python scripts/extract_sms_hash.py --package com.example.app --cert deployment_cert.der
```

Example output:
```text
Package      : com.example.app
Source       : deployment_cert.der
Cert SHA-256 : A1:B2:C3:...:F9
SMS Hash     : FA+9qCX9VSu
```

### Extract From a Keystore (`.jks`, `.keystore`, `.p12`, `.pfx`, `.bks`)

```bash
# macOS / Linux (recommended: pass password via environment variable)
export KEYSTORE_PASSWORD="your-store-password"
python3 scripts/extract_sms_hash.py --package com.example.app --keystore release.jks --alias mykey --storepass-env KEYSTORE_PASSWORD

# Windows PowerShell
$env:KEYSTORE_PASSWORD = "your-store-password"
python scripts/extract_sms_hash.py --package com.example.app --keystore release.jks --alias mykey --storepass-env KEYSTORE_PASSWORD
```

> **Tip:** Omit `--alias` if you don't know the alias name — the script automatically lists every alias in the keystore along with its `Cert SHA-256` and `SMS Hash`.

### Extract From Debug Keystore or Signed APK / AAB

```bash
# Local debug build (~/.android/debug.keystore)
python3 scripts/extract_sms_hash.py --package com.example.app.debug --debug

# Signed APK (v1 / v2 / v3) or AAB
python3 scripts/extract_sms_hash.py --package com.example.app --apk app-release.apk
```

### Machine-Readable & Debug Output Modes

```bash
# Print only the 11-character hash (great for shell variables & CI)
python3 scripts/extract_sms_hash.py --package com.example.app --cert deployment_cert.der --quiet

# Structured JSON output
python3 scripts/extract_sms_hash.py --package com.example.app --cert deployment_cert.der --json

# Show intermediate SHA-256 and Base64 details
python3 scripts/extract_sms_hash.py --package com.example.app --cert deployment_cert.der --verbose
```

### Bash Fallback (macOS / Linux / Git Bash)

```bash
chmod +x scripts/extract_sms_hash.sh
./scripts/extract_sms_hash.sh --package com.example.app --cert deployment_cert.der
```

---

## Google Play App Signing vs. Upload Key

The #1 reason **Android OTP auto-read works locally but fails in production** is hashing the wrong certificate:

| Build Channel | Certificate Used on User Devices | What to Pass to This Tool |
| :--- | :--- | :--- |
| **Google Play Store (Production / Internal / Closed / Open Testing)** | Play **App signing key certificate** | `--cert deployment_cert.der` from Play Console |
| **Sideloaded / Direct Release APK** | Your **Upload / Release keystore** | `--keystore release.jks` or `--apk app-release.apk` |
| **Local Debug Build (Android Studio / Gradle)** | Local **Android debug key** | `--debug` (include `.debug` suffix if configured in `applicationIdSuffix`) |

See [references/play-signing-and-troubleshooting.md](./references/play-signing-and-troubleshooting.md) for detailed Play Console navigation steps and troubleshooting guides.

---

## SMS Message Format & Hash Algorithm

### SMS Retriever Message Requirements

For Google Play Services to automatically deliver the OTP SMS to your app without `READ_SMS` or `RECEIVE_SMS` permissions:

- Maximum length: **140 bytes** (UTF-8 / GSM-7)
- Starts with `<#>` (recommended prefix)
- Contains the one-time verification code
- **Ends** with the exact **11-character app hash**

```text
<#> Your verification code is: 123456
FA+9qCX9VSu
```

### Algorithm Specification

Implements the official [Android SMS Retriever API](https://developers.google.com/identity/sms-retriever/verify) specification:

1. Take the lowercase hex encoding of the leaf X.509 signing certificate's raw DER bytes (`cert_hex`).
2. Concatenate `"{package_name} {cert_hex}"` as UTF-8 (separated by a single ASCII space).
3. Compute `SHA-256` of that string.
4. Truncate to the first **9 bytes** (72 bits).
5. Base64-encode the 9 bytes and take the first **11 characters**.

---

## Frequently Asked Questions (FAQ)

### Why does my OTP auto-fill work in debug/local APK builds but fail on Google Play Store?
If your app uses **Google Play App Signing**, Google re-signs your release with the **App signing key** before delivering it to users. Hashing your local upload keystore produces a hash that only matches locally sideloaded builds. Download `deployment_cert.der` from **Play Console → App integrity → App signing → App signing key certificate** and pass it with `--cert deployment_cert.der`.

### Do I need to convert `deployment_cert.der` to a `.jks` keystore first?
No. Pass `deployment_cert.der` directly to `--cert`. No `keytool -importcert` workaround is needed.

### Does this work for Flutter, React Native, or Expo Android apps?
Yes. The Android SMS Retriever API hash depends only on the Android `applicationId` (package name) and the APK/Play signing certificate — it is identical across Kotlin, Java, Flutter (`smart_auth`, `sms_autofill`, `pinput`), React Native (`react-native-otp-verify`), and Capacitor/Cordova.

### Does this work on Windows without Bash or WSL?
Yes. `scripts/extract_sms_hash.py` runs natively on Windows PowerShell and CMD using standard Python 3.8+. Only `--keystore`, `--debug`, and v1/AAB fallbacks require JDK `keytool` on `PATH`.

### Why is my hash different from an older Bash script I found online?
Older `keytool -exportcert` / `keytool -list -rfc` one-liners often concatenate entire certificate chains (leaf + intermediate + root) or multiple aliases, or miss `applicationIdSuffix` (such as `.debug`). This script hashes strictly the leaf signing certificate and prints `Cert SHA-256` so you can verify it against Play Console.

---

## Security

- Prefer `--storepass-env` or interactive prompts over inline `--storepass` so keystore passwords are never saved in shell history.
- Keystore passwords forwarded to `keytool` use `-storepass:env` rather than command-line arguments.
- `.gitignore` excludes `*.jks`, `*.keystore`, `*.p12`, `*.pfx`, `*.bks`, `*.der`, `*.pem`, `*.crt`, `*.cer`, `*.apk`, and `*.aab` by default to prevent accidental commits of signing secrets.

---

## Running Tests

```bash
# macOS / Linux
python3 -m unittest discover -s tests -v

# Windows (PowerShell / CMD)
python -m unittest discover -s tests -v
```

---

## License

MIT License — see [LICENSE](./LICENSE). Clean-room implementation based on the public Android SMS Retriever API specification.
