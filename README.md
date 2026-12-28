# android-sms-hash

An open-source **Agent Skill** and standalone CLI tool to extract the 11-character **Android SMS Retriever API** app hash — cleanly, cross-platform, and with zero third-party Python dependencies.

## Features

- **Direct certificate support**: Hash `.der`, `.pem`, `.crt`, and `.cer` files directly (no need to convert Play Console `.der` files into a temporary `.jks` keystore).
- **Keystore & debug support**: Extract leaf signing certs from `.jks`, `.keystore`, `.p12`, `.pfx`, `.bks`, or `~/.android/debug.keystore` (`--debug`), handling multi-alias keystores and certificate chains safely.
- **APK/AAB support**: Pure-Python APK Signing Block v2/v3 parser with `keytool -printcert -jarfile` fallback for v1-signed APKs and AABs.
- **Verification built in**: Prints the certificate's SHA-256 fingerprint alongside the 11-character SMS hash so you can cross-check against Google Play Console.
- **Cross-platform**: Python 3.8+ stdlib CLI (`scripts/extract_sms_hash.py`) for Windows, macOS, and Linux, plus a POSIX-friendly Bash script (`scripts/extract_sms_hash.sh`).
- **Automation-friendly**: `--quiet` and `--json` output modes.

## Install as an Agent Skill

This repository is structured as a root-level skill (`SKILL.md` + `scripts/` + `references/`), compatible with the Agent Skills ecosystem.

### Using `skills` CLI
```bash
npx skills add AwaisQazii/android-otp-hash-extractor
```

### Manual install (clone directly into your skills directory)

| Tool | Global path | Project path |
| :--- | :--- | :--- |
| **Antigravity** | `~/.gemini/config/skills/android-sms-hash` | `.agents/skills/android-sms-hash` |
| **Claude Code** | `~/.claude/skills/android-sms-hash` | `.claude/skills/android-sms-hash` |
| **Codex** | `~/.agents/skills/android-sms-hash` | `.agents/skills/android-sms-hash` |
| **Cursor** | `~/.cursor/skills/android-sms-hash` | `.cursor/skills/android-sms-hash` |

Example:
```bash
# Antigravity (global)
git clone https://github.com/AwaisQazii/android-otp-hash-extractor.git ~/.gemini/config/skills/android-sms-hash

# Claude Code (global)
git clone https://github.com/AwaisQazii/android-otp-hash-extractor.git ~/.claude/skills/android-sms-hash

# Codex (global)
git clone https://github.com/AwaisQazii/android-otp-hash-extractor.git ~/.agents/skills/android-sms-hash

# Project-local (Antigravity / Codex)
git clone https://github.com/AwaisQazii/android-otp-hash-extractor.git .agents/skills/android-sms-hash
```

## How to Use (With an AI Agent)

1. Download your Play Console certificate (**Play Console → App integrity → App signing → App signing key certificate → Download `deployment_cert.der`**) — or have your `.jks`/`.p12` keystore or `.apk`/`.aab` ready.
2. Start a chat in your agent and ask naturally, for example:
   - *"Extract the Android SMS Retriever hash for package `com.example.app` using `deployment_cert.der`."*
   - *"Get the SMS OTP hash for my debug build `com.example.app.debug`."*
   - *"Generate the SMS Retriever hash for `com.example.app` from `app-release.apk`."*
3. Cross-check the printed **Cert SHA-256** fingerprint against Play Console to confirm it matches your app signing key.
4. Copy the **11-character SMS Hash** into your backend OTP SMS template:
   ```text
   <#> Your verification code is: 123456
   <11-CHAR-HASH>
   ```

## Standalone CLI Usage

Use `python3` on macOS/Linux and `python` on Windows.

```bash
# Google Play App Signing certificate (.der or .pem)
python3 scripts/extract_sms_hash.py --package com.example.app --cert deployment_cert.der

# Release keystore (recommended: pass password via environment variable)
export KEYSTORE_PASSWORD="your-store-password"
python3 scripts/extract_sms_hash.py --package com.example.app --keystore release.jks --alias mykey --storepass-env KEYSTORE_PASSWORD

# Local debug keystore
python3 scripts/extract_sms_hash.py --package com.example.app.debug --debug

# Signed APK or AAB
python3 scripts/extract_sms_hash.py --package com.example.app --apk app-release.apk

# JSON or quiet output
python3 scripts/extract_sms_hash.py --package com.example.app --cert deployment_cert.der --json
python3 scripts/extract_sms_hash.py --package com.example.app --cert deployment_cert.der --quiet
```

Bash option (macOS/Linux/Git Bash):
```bash
chmod +x scripts/extract_sms_hash.sh
./scripts/extract_sms_hash.sh --package com.example.app --cert deployment_cert.der
```

## Security

- Prefer `--storepass-env` or interactive prompts over inline `--storepass` so passwords are not stored in shell history.
- Passwords passed to `keytool` are forwarded via `-storepass:env`, never placed on the command line.
- `.gitignore` excludes common keystore, certificate, APK, and AAB extensions by default.

## Running Tests

```bash
python3 -m unittest discover -s tests -v
```

On Windows:
```powershell
python -m unittest discover -s tests -v
```

## License

MIT License — see [LICENSE](./LICENSE). Clean-room implementation based on the public Android SMS Retriever API specification.
