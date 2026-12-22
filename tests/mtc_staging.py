#!/usr/bin/env python3
"""Exercise standalone MTC presentation and reload without touching a live site.

Pass a standalone MTC leaf and ML-DSA key, or use --synthetic for an
envelope-only smoke test. The synthetic Merkle proof is intentionally invalid.
This checks server presentation, not MTC trust or ACME issuance.
"""

import argparse
import base64
import grp
import os
from pathlib import Path
import pwd
import re
import signal
import socket
import subprocess
import tempfile
import time


ROOT = Path(__file__).resolve().parents[1]
BIN = ROOT / "target" / "debug" / "httpd-rs"
MTC_ALGORITHM = bytes.fromhex("300a06082b06010505070643")


def tlv(data: bytes) -> tuple[bytes, bytes, bytes]:
    if len(data) < 2:
        raise ValueError("truncated DER")
    head = data[1]
    if head < 128:
        offset, length = 2, head
    else:
        count = head & 127
        if not 1 <= count <= 4 or len(data) < 2 + count:
            raise ValueError("invalid DER length")
        offset = 2 + count
        length = int.from_bytes(data[2:offset], "big")
    end = offset + length
    if end > len(data):
        raise ValueError("truncated DER body")
    return data[:end], data[offset:end], data[end:]


def seq(body: bytes) -> bytes:
    length = len(body)
    if length < 128:
        prefix = bytes([length])
    elif length <= 65535:
        prefix = bytes([0x82]) + length.to_bytes(2, "big")
    else:
        raise ValueError("certificate too large")
    return b"\x30" + prefix + body


def pem_der(data: bytes) -> bytes:
    match = re.search(rb"-----BEGIN CERTIFICATE-----\s*(.*?)\s*-----END CERTIFICATE-----", data, re.S)
    if match is None:
        raise ValueError("no PEM certificate")
    return base64.b64decode(match.group(1), validate=False)


def pem_cert(data: bytes) -> bytes:
    encoded = base64.encodebytes(data)
    return b"-----BEGIN CERTIFICATE-----\n" + encoded + b"-----END CERTIFICATE-----\n"


def signature_algorithm(cert: bytes) -> bytes:
    outer, body, rest = tlv(cert)
    if outer[0] != 0x30 or rest:
        raise ValueError("invalid certificate envelope")
    _, tbs, body = tlv(body)  # TBSCertificate
    fields = []
    while tbs:
        raw, _, tbs = tlv(tbs)
        fields.append(raw)
    inner = fields[2 if fields[0][0] == 0xA0 else 1]
    algorithm, _, body = tlv(body)
    _, _, rest = tlv(body)
    if rest:
        raise ValueError("trailing certificate data")
    if inner != algorithm:
        raise ValueError("inner and outer signature algorithms differ")
    return algorithm


def synthetic_mtc(source: bytes, renewal: bool = False) -> bytes:
    outer, body, rest = tlv(source)
    if outer[0] != 0x30 or rest:
        raise ValueError("invalid source certificate")
    _, tbs_body, body = tlv(body)
    _, _, body = tlv(body)
    _, _, rest = tlv(body)
    if rest:
        raise ValueError("invalid source certificate tail")
    fields = []
    while tbs_body:
        raw, _, tbs_body = tlv(tbs_body)
        fields.append(raw)
    fields[2 if fields[0][0] == 0xA0 else 1] = MTC_ALGORITHM
    proof = bytearray(19)
    proof[13] = 2 if renewal else 1  # distinct subtree, without cosignatures
    signature = b"\x03" + bytes([1 + len(proof)]) + b"\x00" + proof
    return seq(seq(b"".join(fields)) + MTC_ALGORITHM + signature)


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def presented_cert(port: int, hostname: str) -> bytes:
    result = subprocess.run(
        ["openssl", "s_client", "-connect", f"127.0.0.1:{port}",
         "-servername", hostname, "-tls1_3", "-showcerts"],
        input=b"",
        capture_output=True, timeout=10, check=False,
    )
    if result.returncode != 0 or b"New, TLSv1.3" not in result.stdout:
        raise RuntimeError(
            "TLS handshake failed: "
            + result.stderr.decode(errors="replace")[-600:]
            + result.stdout.decode(errors="replace")[-600:]
        )
    try:
        return pem_der(result.stdout)
    except ValueError as error:
        raise RuntimeError(f"no certificate presented: {result.stderr.decode(errors='replace')}") from error


def wait_for_cert(
    port: int, hostname: str, expected: bytes, process: subprocess.Popen, deadline: float
) -> None:
    last_error = None
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(f"httpd-rs exited with status {process.returncode}")
        try:
            if presented_cert(port, hostname) == expected:
                return
            last_error = "a different certificate was presented"
        except (OSError, RuntimeError, subprocess.TimeoutExpired) as error:
            last_error = error
        time.sleep(0.1)
    raise RuntimeError(f"server did not present the expected certificate: {last_error}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--certificate", type=Path)
    parser.add_argument("--key", type=Path)
    parser.add_argument("--renewed-certificate", type=Path)
    parser.add_argument("--renewed-key", type=Path)
    parser.add_argument("--hostname", help="certificate hostname and TLS SNI")
    parser.add_argument("--synthetic", action="store_true")
    args = parser.parse_args()
    if args.synthetic:
        if any((args.certificate, args.key, args.renewed_certificate, args.renewed_key)):
            parser.error("--synthetic cannot be combined with certificate paths")
        fixture = ROOT / "crates" / "server" / "tests" / "fixtures" / "ml_dsa"
        original = pem_der((fixture / "server.pem").read_bytes())
        first = synthetic_mtc(original)
        second = synthetic_mtc(original, renewal=True)
        key = renewed_key = (fixture / "server.key").read_bytes()
        hostname = args.hostname or "localhost"
    else:
        if args.certificate is None or args.key is None or args.hostname is None:
            parser.error("provide --certificate, --key and --hostname, or --synthetic")
        if bool(args.renewed_certificate) != bool(args.renewed_key):
            parser.error("provide both --renewed-certificate and --renewed-key")
        first = pem_der(args.certificate.read_bytes())
        second = pem_der(args.renewed_certificate.read_bytes()) if args.renewed_certificate else None
        key = args.key.read_bytes()
        renewed_key = args.renewed_key.read_bytes() if args.renewed_key else None
        hostname = args.hostname
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}", hostname) or ".." in hostname:
        parser.error("--hostname must be a plain ASCII DNS name")
    if signature_algorithm(first) != MTC_ALGORITHM:
        raise ValueError("input certificate does not use id-alg-mtcProof")
    if second is not None and signature_algorithm(second) != MTC_ALGORITHM:
        raise ValueError("renewed certificate does not use id-alg-mtcProof")
    if not BIN.is_file():
        raise FileNotFoundError(f"build the debug server first: {BIN}")

    with tempfile.TemporaryDirectory(prefix="mtc-staging-", dir=ROOT / "target") as work:
        base = Path(work)
        (base / "logs").mkdir()
        (base / "www").mkdir()
        (base / "www" / "index.html").write_text("mtc staging\n")
        cert_path, key_path = base / "cert.pem", base / "key.pem"
        cert_path.write_bytes(pem_cert(first))
        key_path.write_bytes(key)
        port = free_port()
        config = base / "httpd.conf"
        config.write_text(f'''ServerRoot "{base}"
Listen 127.0.0.1:{port}
PidFile "{base}/logs/httpd-rs.pid"
ErrorLog "{base}/logs/error.log"
User {pwd.getpwuid(os.getuid()).pw_name}
Group {grp.getgrgid(os.getgid()).gr_name}
ServerName {hostname}
Protocols http/1.1
DocumentRoot "{base}/www"
<Directory "{base}/www">
    Require all granted
</Directory>
<VirtualHost *:{port}>
    ServerName {hostname}
    SSLEngine On
    SSLProtocol TLSv1.3
    SSLCertificateFile "{cert_path}"
    SSLCertificateKeyFile "{key_path}"
    DocumentRoot "{base}/www"
</VirtualHost>
''')
        subprocess.run([str(BIN), "-f", str(config), "-t"], check=True)
        with (base / "logs" / "process.log").open("wb") as log:
            process = subprocess.Popen(
                [str(BIN), "-f", str(config), "-DFOREGROUND"],
                stdout=log, stderr=subprocess.STDOUT,
            )
            try:
                wait_for_cert(port, hostname, first, process, time.monotonic() + 15)
                print("standalone MTC envelope presented over TLS 1.3")
                if second is not None:
                    temporary_cert = base / "renewed-cert.pem"
                    temporary_key = base / "renewed-key.pem"
                    temporary_cert.write_bytes(pem_cert(second))
                    temporary_key.write_bytes(renewed_key)
                    temporary_cert.replace(cert_path)
                    temporary_key.replace(key_path)
                    process.send_signal(signal.SIGHUP)
                    wait_for_cert(port, hostname, second, process, time.monotonic() + 15)
                    print("renewed MTC envelope presented after reload")
            finally:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)
        if process.returncode not in (0, -signal.SIGTERM):
            print((base / "logs" / "process.log").read_text(errors="replace"))


if __name__ == "__main__":
    main()
