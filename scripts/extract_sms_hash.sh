#!/usr/bin/env bash
# Compute the 11-character Android SMS Retriever API app hash.
# Clean-room implementation based on the public Android SMS Retriever spec.
# License: MIT

set -euo pipefail

usage() {
  cat <<'EOF'
Usage: extract_sms_hash.sh --package <pkg> [SOURCE] [OPTIONS]

Sources (choose one):
  --cert <file>         X.509 certificate (.der, .pem, .crt, .cer)
  --keystore <file>     Keystore (.jks, .keystore, .p12, .pfx, .bks)
  --debug               Use ~/.android/debug.keystore (androiddebugkey / android)

Options:
  -p, --package <pkg>   Android applicationId / package name (required)
  --alias <alias>       Keystore alias (optional)
  --storepass <pass>    Keystore password (or set KEYSTORE_PASSWORD env var)
  -q, --quiet           Print only the 11-character hash
  -h, --help            Show this help message
EOF
}

PKG=""
CERT_FILE=""
KEYSTORE=""
ALIAS=""
STOREPASS="${KEYSTORE_PASSWORD:-}"
USE_DEBUG=0
QUIET=0

while [ "$#" -gt 0 ]; do
  case "$1" in
    -p|--package)
      [ "$#" -ge 2 ] || { printf 'Error: missing value for %s\n' "$1" >&2; exit 1; }
      PKG="$2"
      shift 2
      ;;
    --cert)
      [ "$#" -ge 2 ] || { printf 'Error: missing value for %s\n' "$1" >&2; exit 1; }
      CERT_FILE="$2"
      shift 2
      ;;
    --keystore)
      [ "$#" -ge 2 ] || { printf 'Error: missing value for %s\n' "$1" >&2; exit 1; }
      KEYSTORE="$2"
      shift 2
      ;;
    --alias)
      [ "$#" -ge 2 ] || { printf 'Error: missing value for %s\n' "$1" >&2; exit 1; }
      ALIAS="$2"
      shift 2
      ;;
    --storepass)
      [ "$#" -ge 2 ] || { printf 'Error: missing value for %s\n' "$1" >&2; exit 1; }
      STOREPASS="$2"
      shift 2
      ;;
    --debug)
      USE_DEBUG=1
      shift
      ;;
    -q|--quiet)
      QUIET=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      printf 'Error: unknown argument: %s\n' "$1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

if [ -z "$PKG" ]; then
  printf 'Error: --package is required\n' >&2
  usage >&2
  exit 1
fi

case "$PKG" in
  *[[:space:]]*)
    printf 'Error: package name must not contain whitespace\n' >&2
    exit 1
    ;;
esac

SOURCE_COUNT=0
[ -n "$CERT_FILE" ] && SOURCE_COUNT=$((SOURCE_COUNT + 1))
[ -n "$KEYSTORE" ] && SOURCE_COUNT=$((SOURCE_COUNT + 1))
[ "$USE_DEBUG" -eq 1 ] && SOURCE_COUNT=$((SOURCE_COUNT + 1))

if [ "$SOURCE_COUNT" -ne 1 ]; then
  printf 'Error: specify exactly one of --cert, --keystore, or --debug\n' >&2
  exit 1
fi

TMP_DER="$(mktemp)"
trap 'rm -f "$TMP_DER"' EXIT

extract_first_pem_to_der() {
  awk '
    /-----BEGIN CERTIFICATE-----/ { found=1; next }
    /-----END CERTIFICATE-----/   { if (found) exit }
    found { print }
  ' | tr -d '[:space:]' | base64 -d > "$TMP_DER"
}

if [ "$USE_DEBUG" -eq 1 ]; then
  KEYSTORE="${HOME}/.android/debug.keystore"
  ALIAS="androiddebugkey"
  STOREPASS="android"
fi

if [ -n "$CERT_FILE" ]; then
  if [ ! -f "$CERT_FILE" ]; then
    printf 'Error: certificate file not found: %s\n' "$CERT_FILE" >&2
    exit 1
  fi
  if grep -q '-----BEGIN CERTIFICATE-----' "$CERT_FILE" 2>/dev/null; then
    extract_first_pem_to_der < "$CERT_FILE"
  else
    cp "$CERT_FILE" "$TMP_DER"
  fi
else
  if [ ! -f "$KEYSTORE" ]; then
    printf 'Error: keystore file not found: %s\n' "$KEYSTORE" >&2
    exit 1
  fi
  if ! command -v keytool >/dev/null 2>&1; then
    printf 'Error: keytool not found on PATH\n' >&2
    exit 1
  fi
  KT_ARGS=(-J-Duser.language=en -J-Duser.country=US -list -rfc -keystore "$KEYSTORE")
  if [ -n "$ALIAS" ]; then
    KT_ARGS+=(-alias "$ALIAS")
  fi
  if [ -n "$STOREPASS" ]; then
    KT_ARGS+=(-storepass:env _ANDROID_SMS_HASH_STOREPASS)
    export _ANDROID_SMS_HASH_STOREPASS="$STOREPASS"
  fi
  KT_OUT="$(keytool "${KT_ARGS[@]}")"
  unset _ANDROID_SMS_HASH_STOREPASS
  printf '%s\n' "$KT_OUT" | extract_first_pem_to_der
fi

if [ ! -s "$TMP_DER" ]; then
  printf 'Error: failed to extract DER certificate bytes\n' >&2
  exit 1
fi

CERT_HEX="$(od -An -tx1 -v "$TMP_DER" | tr -d '[:space:]')"
PAYLOAD="${PKG} ${CERT_HEX}"

if command -v openssl >/dev/null 2>&1; then
  SMS_HASH="$(printf '%s' "$PAYLOAD" | openssl dgst -sha256 -binary | head -c 9 | openssl base64 -A | cut -c1-11)"
elif command -v python3 >/dev/null 2>&1; then
  SMS_HASH="$(python3 -c 'import base64, hashlib, sys; d=hashlib.sha256(sys.argv[1].encode("utf-8")).digest()[:9]; print(base64.b64encode(d).decode("ascii")[:11])' "$PAYLOAD")"
elif command -v python >/dev/null 2>&1; then
  SMS_HASH="$(python -c 'import base64, hashlib, sys; d=hashlib.sha256(sys.argv[1].encode("utf-8")).digest()[:9]; print(base64.b64encode(d).decode("ascii")[:11])' "$PAYLOAD")"
else
  printf 'Error: requires openssl, python3, or python for SHA-256 hashing\n' >&2
  exit 1
fi

if [ "$QUIET" -eq 1 ]; then
  printf '%s\n' "$SMS_HASH"
  exit 0
fi

printf 'Package Name: %s\n' "$PKG"
printf 'SMS Hash:     %s\n' "$SMS_HASH"
printf '\nExample SMS Retriever message:\n'
printf '<#> Your verification code is: 123456\n%s\n' "$SMS_HASH"
