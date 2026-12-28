"""Tests for scripts/extract_sms_hash.py and scripts/extract_sms_hash.sh."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
PY_SCRIPT = REPO_ROOT / "scripts" / "extract_sms_hash.py"
SH_SCRIPT = REPO_ROOT / "scripts" / "extract_sms_hash.sh"

sys.path.insert(0, str(REPO_ROOT / "scripts"))
import extract_sms_hash as mod  # noqa: E402


def expected_hash(package: str, cert_der: bytes) -> str:
    payload = f"{package} {cert_der.hex()}".encode("utf-8")
    digest = hashlib.sha256(payload).digest()
    return base64.b64encode(digest[:9]).decode("ascii")[:11]


def expected_fingerprint(cert_der: bytes) -> str:
    return ":".join(f"{b:02X}" for b in hashlib.sha256(cert_der).digest())


def run_cli(*args: str, env: dict | None = None) -> subprocess.CompletedProcess[str]:
    cmd = [sys.executable, str(PY_SCRIPT), *args]
    return subprocess.run(
        cmd,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        check=False,
    )


def _lp(data: bytes) -> bytes:
    return struct.pack("<I", len(data)) + data


def build_synthetic_v2_apk(apk_path: Path, cert_der: bytes, sig_id: int = 0x7109871A) -> None:
    """Create a valid minimal ZIP containing an APK Signing Block v2/v3 with cert_der."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr("AndroidManifest.xml", b"dummy")
    raw_zip = buf.getvalue()

    eocd_offset = raw_zip.rfind(b"\x50\x4b\x05\x06")
    assert eocd_offset != -1
    (cd_offset,) = struct.unpack_from("<I", raw_zip, eocd_offset + 16)
    cd_size = eocd_offset - cd_offset

    # Build v2/v3 signer block: signed_data = digests(lp) + certs(lp) + attrs(lp)
    digests = b""
    certs = _lp(cert_der)
    attrs = b""
    signed_data = _lp(digests) + _lp(certs) + _lp(attrs)
    signer = _lp(signed_data) + _lp(b"") + _lp(b"")
    signers = _lp(signer)
    value = _lp(signers)

    pair_body = struct.pack("<I", sig_id) + value
    pair = struct.pack("<Q", len(pair_body)) + pair_body

    block_size = len(pair) + 24  # pairs + footer_size(8) + magic(16)
    apk_sig_block = (
        struct.pack("<Q", block_size)
        + pair
        + struct.pack("<Q", block_size)
        + b"APK Sig Block 42"
    )

    new_cd_offset = cd_offset + len(apk_sig_block)
    eocd = bytearray(raw_zip[eocd_offset:])
    struct.pack_into("<I", eocd, 16, new_cd_offset)

    final_bytes = (
        raw_zip[:cd_offset]
        + apk_sig_block
        + raw_zip[cd_offset : cd_offset + cd_size]
        + bytes(eocd)
    )
    apk_path.write_bytes(final_bytes)


class TestAlgorithmAndValidation(unittest.TestCase):
    def test_algorithm_vector(self) -> None:
        fake_der = b"\x30\x82\x01\x02" + bytes(range(32))
        pkg = "com.example.demo"
        result = mod.compute_sms_hash(pkg, fake_der)
        self.assertEqual(result["sms_hash"], expected_hash(pkg, fake_der))
        self.assertEqual(len(result["sms_hash"]), 11)
        self.assertEqual(result["cert_sha256_fingerprint"], expected_fingerprint(fake_der))

    def test_invalid_der_rejected(self) -> None:
        with self.assertRaises(mod.HashExtractionError):
            mod.compute_sms_hash("com.example.demo", b"\x00\x01\x02")

    def test_invalid_package_rejected(self) -> None:
        with self.assertRaises(mod.HashExtractionError):
            mod.compute_sms_hash("com.example bad", b"\x30\x01")

    def test_shell_script_uses_lf_line_endings(self) -> None:
        raw = SH_SCRIPT.read_bytes()
        self.assertNotIn(b"\r\n", raw, "scripts/extract_sms_hash.sh must use LF line endings")


@unittest.skipUnless(shutil.which("keytool"), "keytool not available on PATH")
class TestKeytoolIntegration(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.pkg = "com.example.testapp"
        self.password = "testpass123"

        self.p12_path = self.dir / "test.p12"
        self.jks_path = self.dir / "test.jks"
        self.der_path = self.dir / "cert.der"
        self.pem_path = self.dir / "cert.pem"
        self.chain_path = self.dir / "chain.pem"
        self.apk_path = self.dir / "synthetic.apk"

        self._run_keytool(
            "-genkeypair",
            "-alias", "appkey",
            "-keyalg", "RSA",
            "-keysize", "2048",
            "-validity", "365",
            "-dname", "CN=Test App,O=Example,C=US",
            "-keystore", str(self.p12_path),
            "-storetype", "PKCS12",
            "-storepass", self.password,
            "-keypass", self.password,
        )
        # Second key in PKCS12 to test multi-alias handling
        self._run_keytool(
            "-genkeypair",
            "-alias", "secondkey",
            "-keyalg", "RSA",
            "-keysize", "2048",
            "-validity", "365",
            "-dname", "CN=Second App,O=Example,C=US",
            "-keystore", str(self.p12_path),
            "-storetype", "PKCS12",
            "-storepass", self.password,
            "-keypass", self.password,
        )
        self._run_keytool(
            "-exportcert",
            "-alias", "appkey",
            "-keystore", str(self.p12_path),
            "-storepass", self.password,
            "-file", str(self.der_path),
        )
        self._run_keytool(
            "-exportcert",
            "-rfc",
            "-alias", "appkey",
            "-keystore", str(self.p12_path),
            "-storepass", self.password,
            "-file", str(self.pem_path),
        )
        second_pem = self.dir / "second.pem"
        self._run_keytool(
            "-exportcert",
            "-rfc",
            "-alias", "secondkey",
            "-keystore", str(self.p12_path),
            "-storepass", self.password,
            "-file", str(second_pem),
        )
        self.chain_path.write_text(
            self.pem_path.read_text(encoding="utf-8")
            + "\n"
            + second_pem.read_text(encoding="utf-8"),
            encoding="utf-8",
        )
        self._run_keytool(
            "-importkeystore",
            "-srckeystore", str(self.p12_path),
            "-srcstoretype", "PKCS12",
            "-srcstorepass", self.password,
            "-srcalias", "appkey",
            "-destkeystore", str(self.jks_path),
            "-deststoretype", "JKS",
            "-deststorepass", self.password,
            "-destalias", "appkey",
        )
        self.cert_der = self.der_path.read_bytes()
        self.second_der = mod.decode_first_pem_certificate(
            second_pem.read_text(encoding="utf-8"), str(second_pem)
        )
        self.expected_app_hash = expected_hash(self.pkg, self.cert_der)
        self.expected_second_hash = expected_hash(self.pkg, self.second_der)
        self.expected_fp = expected_fingerprint(self.cert_der)
        build_synthetic_v2_apk(self.apk_path, self.cert_der)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _run_keytool(self, *args: str) -> None:
        proc = subprocess.run(
            ["keytool", *args],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            self.fail(f"keytool setup failed: {proc.stderr or proc.stdout}")

    def test_all_sources_produce_identical_hash(self) -> None:
        cases = [
            ("--cert", str(self.der_path)),
            ("--cert", str(self.pem_path)),
            ("--cert", str(self.chain_path)),
            ("--cert-hex", self.cert_der.hex()),
            ("--keystore", str(self.jks_path), "--alias", "appkey", "--storepass", self.password),
            ("--keystore", str(self.p12_path), "--alias", "appkey", "--storepass", self.password),
            ("--apk", str(self.apk_path)),
        ]
        for extra in cases:
            with self.subTest(args=extra):
                proc = run_cli("--package", self.pkg, *extra, "--json")
                self.assertEqual(proc.returncode, 0, proc.stderr)
                data = json.loads(proc.stdout)
                self.assertEqual(data["package"], self.pkg)
                self.assertEqual(len(data["results"]), 1)
                self.assertEqual(data["results"][0]["sms_hash"], self.expected_app_hash)
                self.assertEqual(
                    data["results"][0]["cert_sha256_fingerprint"], self.expected_fp
                )

    def test_multi_alias_keystore(self) -> None:
        proc = run_cli(
            "--package", self.pkg,
            "--keystore", str(self.p12_path),
            "--storepass", self.password,
            "--json",
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        data = json.loads(proc.stdout)
        by_alias = {r["alias"]: r["sms_hash"] for r in data["results"]}
        self.assertEqual(
            by_alias,
            {"appkey": self.expected_app_hash, "secondkey": self.expected_second_hash},
        )

        single = run_cli(
            "--package", self.pkg,
            "--keystore", str(self.p12_path),
            "--alias", "secondkey",
            "--storepass", self.password,
            "--quiet",
        )
        self.assertEqual(single.returncode, 0, single.stderr)
        self.assertEqual(single.stdout.strip(), self.expected_second_hash)

    def test_storepass_env(self) -> None:
        env = os.environ.copy()
        env["MY_KS_PASS"] = self.password
        proc = run_cli(
            "--package", self.pkg,
            "--keystore", str(self.p12_path),
            "--alias", "appkey",
            "--storepass-env", "MY_KS_PASS",
            "--quiet",
            env=env,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout.strip(), self.expected_app_hash)

    def test_verbose_mode(self) -> None:
        proc = run_cli(
            "--package", self.pkg,
            "--cert", str(self.der_path),
            "--verbose",
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn(self.expected_app_hash, proc.stdout)
        self.assertIn("DER bytes:", proc.stdout)
        self.assertIn("Payload SHA:", proc.stdout)
        self.assertIn("First 9 B:", proc.stdout)
        self.assertIn("Base64 (12):", proc.stdout)

    def test_error_cases_exit_1(self) -> None:
        bad_der = self.dir / "bad.der"
        bad_der.write_bytes(b"not a der cert")

        bad_cases = [
            ("--cert", str(self.dir / "missing.der")),
            ("--cert", str(bad_der)),
            ("--keystore", str(self.p12_path), "--alias", "nope", "--storepass", self.password),
            ("--keystore", str(self.p12_path), "--alias", "appkey", "--storepass", "wrongpass"),
        ]
        for extra in bad_cases:
            with self.subTest(args=extra):
                proc = run_cli("--package", self.pkg, *extra)
                self.assertEqual(proc.returncode, 1)


if __name__ == "__main__":
    unittest.main()
