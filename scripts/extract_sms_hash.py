#!/usr/bin/env python3
"""Extract the 11-character Android SMS Retriever API app hash.

Clean-room implementation based on the public Android SMS Retriever API
specification. Zero third-party dependencies (Python 3.8+ standard library).
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
from pathlib import Path
from typing import Dict, List, Optional, Tuple

APK_SIG_BLOCK_MAGIC = b"APK Sig Block 42"
APK_SIGNATURE_SCHEME_V2_ID = 0x7109871A
APK_SIGNATURE_SCHEME_V3_ID = 0xF05368C0
ZIP_EOCD_SIGNATURE = b"\x50\x4b\x05\x06"
STOREPASS_ENV_KEY = "_ANDROID_SMS_HASH_STOREPASS"

PEM_CERT_PATTERN = re.compile(
    r"-----BEGIN CERTIFICATE-----\s*(.*?)\s*-----END CERTIFICATE-----",
    re.DOTALL,
)
ALIAS_LINE_PATTERN = re.compile(r"^Alias name:\s*(.+?)\s*$")
SIGNER_HEADER_PATTERN = re.compile(r"^Signer\s+#(\d+):", re.IGNORECASE)


class HashExtractionError(Exception):
    """User-facing error raised when extracting a certificate or computing a hash."""


def compute_sms_hash(package_name: str, cert_der: bytes) -> Dict[str, object]:
    """Compute the Android SMS Retriever hash and verification metadata."""
    if not package_name or any(ch.isspace() for ch in package_name):
        raise HashExtractionError(
            "Invalid package name: must be non-empty and contain no whitespace."
        )
    validate_der_certificate(cert_der)

    cert_hex = cert_der.hex()
    payload = f"{package_name} {cert_hex}".encode("utf-8")
    digest = hashlib.sha256(payload).digest()
    first_nine = digest[:9]
    b64_full = base64.b64encode(first_nine).decode("ascii")
    sms_hash = b64_full[:11]
    cert_sha256 = hashlib.sha256(cert_der).digest()
    cert_fingerprint = ":".join(f"{b:02X}" for b in cert_sha256)

    return {
        "sms_hash": sms_hash,
        "cert_sha256_fingerprint": cert_fingerprint,
        "details": {
            "cert_der_bytes": len(cert_der),
            "payload_sha256_hex": digest.hex(),
            "truncated_9_bytes_hex": first_nine.hex(),
            "base64_12_chars": b64_full,
        },
    }


def validate_der_certificate(cert_der: bytes) -> None:
    """Perform basic structural check that bytes look like a DER X.509 certificate."""
    if not cert_der:
        raise HashExtractionError("Certificate data is empty.")
    if cert_der[0] != 0x30:
        raise HashExtractionError(
            "Certificate does not appear to be valid DER-encoded X.509 data "
            f"(expected leading ASN.1 SEQUENCE byte 0x30, got 0x{cert_der[0]:02x})."
        )


def decode_first_pem_certificate(text: str, source_label: str) -> bytes:
    """Extract and base64-decode the first PEM certificate block (leaf cert)."""
    match = PEM_CERT_PATTERN.search(text)
    if not match:
        raise HashExtractionError(f"No PEM certificate block found in {source_label}.")
    b64_body = "".join(match.group(1).split())
    try:
        cert_der = base64.b64decode(b64_body, validate=True)
    except ValueError as exc:
        raise HashExtractionError(
            f"Invalid Base64 data inside PEM certificate from {source_label}: {exc}"
        ) from exc
    validate_der_certificate(cert_der)
    return cert_der


def load_cert_file(path: Path) -> List[Tuple[Optional[str], str, bytes]]:
    """Load a leaf X.509 certificate from a DER or PEM file."""
    if not path.is_file():
        raise HashExtractionError(f"Certificate file not found: {path}")
    raw = path.read_bytes()
    if b"-----BEGIN CERTIFICATE-----" in raw:
        text = raw.decode("ascii", errors="ignore")
        cert_der = decode_first_pem_certificate(text, str(path))
    else:
        validate_der_certificate(raw)
        cert_der = raw
    return [(None, str(path), cert_der)]


def load_cert_hex(hex_value: str) -> List[Tuple[Optional[str], str, bytes]]:
    """Load a DER X.509 certificate from a hex string."""
    cleaned = re.sub(r"[\s:]+", "", hex_value)
    if not cleaned:
        raise HashExtractionError("Certificate hex string is empty.")
    if len(cleaned) % 2 != 0:
        raise HashExtractionError("Certificate hex string must have an even length.")
    try:
        cert_der = bytes.fromhex(cleaned)
    except ValueError as exc:
        raise HashExtractionError(f"Invalid hex string for --cert-hex: {exc}") from exc
    validate_der_certificate(cert_der)
    return [(None, "hex-input", cert_der)]


def find_keytool() -> str:
    """Locate the keytool binary on PATH."""
    keytool = shutil.which("keytool")
    if not keytool:
        raise HashExtractionError(
            "'keytool' was not found on PATH. Install a JDK/JRE and ensure JAVA_HOME/bin is on PATH."
        )
    return keytool


def run_keytool(
    args: List[str],
    storepass: Optional[str],
    allow_empty_pass_fallback: bool = True,
) -> str:
    """Run keytool with English locale and safe password passing via environment variable."""
    keytool = find_keytool()
    cmd = [keytool, "-J-Duser.language=en", "-J-Duser.country=US", *args]
    env = os.environ.copy()

    if storepass is not None:
        cmd.extend(["-storepass:env", STOREPASS_ENV_KEY])
        env[STOREPASS_ENV_KEY] = storepass
        result = subprocess.run(
            cmd,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
    elif sys.stdin.isatty():
        result = subprocess.run(
            cmd,
            env=env,
            stdout=subprocess.PIPE,
            stderr=None,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
    else:
        stdin_data = "\n" if allow_empty_pass_fallback else ""
        result = subprocess.run(
            cmd,
            env=env,
            input=stdin_data,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )

    if result.returncode != 0:
        err_text = (result.stderr or result.stdout or "").strip()
        if storepass is None and not sys.stdin.isatty():
            raise HashExtractionError(
                "keytool failed without a password. Pass --storepass or --storepass-env.\n"
                f"Details: {err_text}"
            )
        raise HashExtractionError(f"keytool failed (exit {result.returncode}): {err_text}")

    return result.stdout


def parse_keytool_list_rfc(
    output: str,
    keystore_path: Path,
    requested_alias: Optional[str],
) -> List[Tuple[Optional[str], str, bytes]]:
    """Parse `keytool -list -rfc` output, extracting only the leaf cert per alias."""
    entries: List[Tuple[Optional[str], str, bytes]] = []
    current_alias: Optional[str] = None
    in_cert = False
    got_cert_for_alias = False
    cert_lines: List[str] = []

    def commit_cert() -> None:
        nonlocal got_cert_for_alias, cert_lines
        if cert_lines and not got_cert_for_alias:
            pem_text = "\n".join(cert_lines)
            label = current_alias or requested_alias or str(keystore_path)
            cert_der = decode_first_pem_certificate(pem_text, f"{keystore_path} ({label})")
            alias_label = current_alias or requested_alias
            entries.append((alias_label, str(keystore_path), cert_der))
            got_cert_for_alias = True
        cert_lines = []

    for line in output.splitlines():
        alias_match = ALIAS_LINE_PATTERN.match(line)
        if alias_match and not in_cert:
            current_alias = alias_match.group(1)
            got_cert_for_alias = False
            cert_lines = []
            continue

        if "-----BEGIN CERTIFICATE-----" in line:
            if not got_cert_for_alias:
                in_cert = True
                cert_lines = [line]
            continue

        if in_cert:
            cert_lines.append(line)
            if "-----END CERTIFICATE-----" in line:
                in_cert = False
                commit_cert()

    if not entries:
        if requested_alias:
            raise HashExtractionError(
                f"No certificate found for alias '{requested_alias}' in {keystore_path}."
            )
        raise HashExtractionError(
            f"No certificate entries found in keystore: {keystore_path}"
        )
    return entries


def load_keystore(
    path: Path,
    alias: Optional[str] = None,
    storepass: Optional[str] = None,
    storetype: Optional[str] = None,
) -> List[Tuple[Optional[str], str, bytes]]:
    """Extract leaf signing certificate(s) from a Java keystore or PKCS12 archive."""
    if not path.is_file():
        raise HashExtractionError(f"Keystore file not found: {path}")

    args = ["-list", "-rfc", "-keystore", str(path)]
    if alias:
        args.extend(["-alias", alias])
    if storetype:
        args.extend(["-storetype", storetype])

    output = run_keytool(args, storepass=storepass)
    return parse_keytool_list_rfc(output, path, alias)


def _read_u32_lp(buf: bytes, offset: int) -> Tuple[bytes, int]:
    """Read a little-endian uint32 length-prefixed slice from buf."""
    if offset + 4 > len(buf):
        raise HashExtractionError("Truncated length prefix in APK Signing Block.")
    (length,) = struct.unpack_from("<I", buf, offset)
    start = offset + 4
    end = start + length
    if end > len(buf):
        raise HashExtractionError("Truncated payload in APK Signing Block.")
    return buf[start:end], end


def _extract_certs_from_v2_v3_value(value: bytes, scheme: str) -> List[Tuple[str, bytes]]:
    """Parse signers -> signed_data -> skip digests -> first cert per signer."""
    certs: List[Tuple[str, bytes]] = []
    signers, _ = _read_u32_lp(value, 0)
    pos = 0
    while pos < len(signers):
        signer, pos = _read_u32_lp(signers, pos)
        signed_data, _ = _read_u32_lp(signer, 0)
        # signed_data layout: digests (lp), certificates (lp), ...
        _, after_digests = _read_u32_lp(signed_data, 0)
        certificates, _ = _read_u32_lp(signed_data, after_digests)
        if not certificates:
            continue
        first_cert, _ = _read_u32_lp(certificates, 0)
        validate_der_certificate(first_cert)
        certs.append((scheme, first_cert))
    return certs


def extract_apk_sig_block_certs(path: Path) -> List[Tuple[Optional[str], str, bytes]]:
    """Attempt pure-Python extraction of leaf signing certs from APK Sig Block v2/v3."""
    file_size = path.stat().st_size
    if file_size < 22:
        return []

    search_size = min(file_size, 65536 + 22)
    with path.open("rb") as fh:
        fh.seek(file_size - search_size)
        tail = fh.read(search_size)

        eocd_rel = tail.rfind(ZIP_EOCD_SIGNATURE)
        eocd_offset = None
        while eocd_rel != -1:
            if eocd_rel + 22 <= len(tail):
                (comment_len,) = struct.unpack_from("<H", tail, eocd_rel + 20)
                if eocd_rel + 22 + comment_len == len(tail):
                    eocd_offset = file_size - search_size + eocd_rel
                    break
            eocd_rel = tail.rfind(ZIP_EOCD_SIGNATURE, 0, eocd_rel)

        if eocd_offset is None:
            return []

        fh.seek(eocd_offset + 16)
        (cd_offset,) = struct.unpack("<I", fh.read(4))
        if cd_offset < 32 or cd_offset > eocd_offset:
            return []

        fh.seek(cd_offset - 24)
        footer_size, magic = struct.unpack("<Q16s", fh.read(24))
        if magic != APK_SIG_BLOCK_MAGIC:
            return []

        block_start = cd_offset - 8 - footer_size
        if block_start < 0:
            return []

        fh.seek(block_start)
        (header_size,) = struct.unpack("<Q", fh.read(8))
        if header_size != footer_size:
            return []

        pairs_len = footer_size - 24
        if pairs_len < 0:
            return []
        pairs_data = fh.read(pairs_len)

    found: List[Tuple[str, bytes]] = []
    pos = 0
    while pos + 12 <= len(pairs_data):
        (pair_len,) = struct.unpack_from("<Q", pairs_data, pos)
        pos += 8
        if pair_len < 4 or pos + pair_len > len(pairs_data):
            break
        (pair_id,) = struct.unpack_from("<I", pairs_data, pos)
        value = pairs_data[pos + 4 : pos + pair_len]
        pos += pair_len

        if pair_id == APK_SIGNATURE_SCHEME_V2_ID:
            found.extend(_extract_certs_from_v2_v3_value(value, "apk-v2"))
        elif pair_id == APK_SIGNATURE_SCHEME_V3_ID:
            found.extend(_extract_certs_from_v2_v3_value(value, "apk-v3"))

    deduped: List[Tuple[Optional[str], str, bytes]] = []
    seen = set()
    for scheme, cert_der in found:
        if cert_der in seen:
            continue
        seen.add(cert_der)
        deduped.append((scheme, str(path), cert_der))
    return deduped


def parse_keytool_jarfile_output(output: str, path: Path) -> List[Tuple[Optional[str], str, bytes]]:
    """Parse `keytool -printcert -rfc -jarfile` output into leaf certs per signer."""
    entries: List[Tuple[Optional[str], str, bytes]] = []
    current_signer: Optional[str] = None
    in_cert = False
    got_cert = False
    cert_lines: List[str] = []

    def commit() -> None:
        nonlocal got_cert, cert_lines
        if cert_lines and not got_cert:
            label = current_signer or "jar-signer"
            cert_der = decode_first_pem_certificate("\n".join(cert_lines), f"{path} ({label})")
            entries.append((label, str(path), cert_der))
            got_cert = True
        cert_lines = []

    for line in output.splitlines():
        signer_match = SIGNER_HEADER_PATTERN.match(line.strip())
        if signer_match and not in_cert:
            current_signer = f"signer-{signer_match.group(1)}"
            got_cert = False
            cert_lines = []
            continue
        if "-----BEGIN CERTIFICATE-----" in line:
            if not got_cert:
                in_cert = True
                cert_lines = [line]
            continue
        if in_cert:
            cert_lines.append(line)
            if "-----END CERTIFICATE-----" in line:
                in_cert = False
                commit()

    if not entries:
        raise HashExtractionError(
            f"No signing certificates found in archive: {path}"
        )
    return entries


def load_apk_or_aab(path: Path) -> List[Tuple[Optional[str], str, bytes]]:
    """Extract signing certificate(s) from an APK or AAB file."""
    if not path.is_file():
        raise HashExtractionError(f"APK/AAB file not found: {path}")

    v2_v3_certs = extract_apk_sig_block_certs(path)
    if v2_v3_certs:
        return v2_v3_certs

    output = run_keytool(
        ["-printcert", "-rfc", "-jarfile", str(path)],
        storepass=None,
        allow_empty_pass_fallback=False,
    )
    return parse_keytool_jarfile_output(output, path)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Compute the 11-character Android SMS Retriever API hash.",
    )
    parser.add_argument(
        "-p",
        "--package",
        required=True,
        help="Android applicationId / package name (e.g. com.example.app).",
    )

    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument(
        "--cert",
        type=Path,
        help="Path to an X.509 certificate file (.der, .pem, .crt, .cer).",
    )
    source.add_argument(
        "--keystore",
        type=Path,
        help="Path to a keystore file (.jks, .keystore, .p12, .pfx, .bks).",
    )
    source.add_argument(
        "--debug",
        action="store_true",
        help="Use the default Android debug keystore (~/.android/debug.keystore).",
    )
    source.add_argument(
        "--apk",
        type=Path,
        help="Path to a signed .apk or .aab archive.",
    )
    source.add_argument(
        "--cert-hex",
        help="Hex-encoded DER X.509 certificate bytes.",
    )

    parser.add_argument("--alias", help="Keystore alias (optional; defaults to all aliases).")
    pass_group = parser.add_mutually_exclusive_group()
    pass_group.add_argument("--storepass", help="Keystore password.")
    pass_group.add_argument(
        "--storepass-env",
        help="Name of environment variable holding the keystore password.",
    )
    parser.add_argument("--storetype", help="Explicit keystore type (e.g. JKS, PKCS12).")

    output_group = parser.add_mutually_exclusive_group()
    output_group.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        help="Print only the 11-character hash (one per line if multiple).",
    )
    output_group.add_argument(
        "--json",
        action="store_true",
        help="Output results as JSON.",
    )

    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Include intermediate hashing values.",
    )
    return parser


def resolve_storepass(args: argparse.Namespace) -> Optional[str]:
    if args.storepass is not None:
        return args.storepass
    if args.storepass_env:
        if args.storepass_env not in os.environ:
            raise HashExtractionError(
                f"Environment variable '{args.storepass_env}' is not set."
            )
        return os.environ[args.storepass_env]
    return None


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.cert is not None:
            certs = load_cert_file(args.cert)
        elif args.cert_hex is not None:
            certs = load_cert_hex(args.cert_hex)
        elif args.debug:
            debug_ks = Path.home() / ".android" / "debug.keystore"
            if not debug_ks.is_file():
                raise HashExtractionError(
                    f"Android debug keystore not found at {debug_ks}. "
                    "Build a debug APK once or pass --keystore explicitly."
                )
            certs = load_keystore(debug_ks, alias="androiddebugkey", storepass="android")
        elif args.keystore is not None:
            storepass = resolve_storepass(args)
            certs = load_keystore(
                args.keystore,
                alias=args.alias,
                storepass=storepass,
                storetype=args.storetype,
            )
        elif args.apk is not None:
            certs = load_apk_or_aab(args.apk)
        else:
            raise HashExtractionError("No certificate source specified.")

        results = []
        for alias, source, cert_der in certs:
            computed = compute_sms_hash(args.package, cert_der)
            entry: Dict[str, object] = {
                "alias": alias,
                "source": source,
                "cert_sha256_fingerprint": computed["cert_sha256_fingerprint"],
                "sms_hash": computed["sms_hash"],
            }
            if args.verbose:
                entry["details"] = computed["details"]
            results.append(entry)
    except HashExtractionError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    if args.quiet:
        for entry in results:
            print(entry["sms_hash"])
        return 0

    if args.json:
        print(json.dumps({"package": args.package, "results": results}, indent=2))
        return 0

    print(f"Package Name: {args.package}")
    for idx, entry in enumerate(results, start=1):
        if len(results) > 1:
            print(f"\n--- Entry {idx} ---")
        print(f"Source:       {entry['source']}")
        if entry["alias"]:
            print(f"Alias:        {entry['alias']}")
        print(f"Cert SHA-256: {entry['cert_sha256_fingerprint']}")
        print(f"SMS Hash:     {entry['sms_hash']}")
        if args.verbose and "details" in entry:
            details = entry["details"]
            assert isinstance(details, dict)
            print(f"DER bytes:    {details['cert_der_bytes']}")
            print(f"Payload SHA:  {details['payload_sha256_hex']}")
            print(f"First 9 B:    {details['truncated_9_bytes_hex']}")
            print(f"Base64 (12):  {details['base64_12_chars']}")

    sample_hash = results[0]["sms_hash"]
    print("\nExample SMS Retriever message:")
    print(f"<#> Your verification code is: 123456\n{sample_hash}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
