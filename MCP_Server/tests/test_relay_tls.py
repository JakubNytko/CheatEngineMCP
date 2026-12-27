"""Real TLS and authentication on loopback. Never open a CE pipe here."""
import datetime as dt
import json
import os
from pathlib import Path
import secrets
import socket
import ssl
import struct
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

SERVER = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SERVER))

if sys.platform == "win32":
    import ce_tcp_relay as relay
    import mcp_cheatengine as srv


def make_certificates(directory):
    """Issue a short-lived localhost-only certificate in a temporary directory."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    now = dt.datetime.now(dt.timezone.utc)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Local relay test CA")])
    host_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    ca_key = ec.generate_private_key(ec.SECP256R1())
    key = ec.generate_private_key(ec.SECP256R1())

    def certificate(name, public_key, ca):
        builder = (x509.CertificateBuilder().issuer_name(ca_name).subject_name(name)
                   .public_key(public_key).serial_number(x509.random_serial_number())
                   .not_valid_before(now - dt.timedelta(minutes=1))
                   .not_valid_after(now + dt.timedelta(hours=1))
                   .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
                   .add_extension(x509.KeyUsage(True, False, False, False, False, ca, ca, False, False),
                                  critical=True)
                   .add_extension(x509.SubjectKeyIdentifier.from_public_key(public_key), critical=False)
                   .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
                                  critical=False))
        if not ca:
            builder = (builder.add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), False)
                       .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False))
        return builder.sign(ca_key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM)

    ca, cert, private = (Path(directory) / n for n in ("ca.pem", "cert.pem", "key.pem"))
    ca.write_bytes(certificate(ca_name, ca_key.public_key(), True))
    cert.write_bytes(certificate(host_name, key.public_key(), False))
    private.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                          serialization.NoEncryption()))
    return str(ca), str(cert), str(private)


@unittest.skipUnless(sys.platform == "win32", "Windows relay")
class TestRelayTLS(unittest.TestCase):
    def setUp(self):
        folder = self.enterContext(tempfile.TemporaryDirectory())
        self.ca, cert, key = make_certificates(folder)
        self.token = secrets.token_urlsafe(24)
        self.enterContext(patch.multiple(relay, AUTH_TOKEN=self.token, _AUTH_FAILURES={},
                                         TLS_CONTEXT=relay.build_tls_context(cert, key)))
        self.exchange = self.enterContext(patch.object(relay.RelayHandler, "_exchange_with_pipe",
                                                       side_effect=self.reply))
        server = relay.create_relay_server("127.0.0.1", 0)
        self.port = server.server_address[1]
        self.addCleanup(server.server_close)
        self.errors = self.enterContext(patch.object(server, "handle_error"))
        thread = threading.Thread(target=server.serve_forever, args=(.02,), daemon=True)
        thread.start()
        self.addCleanup(thread.join, 3)
        self.addCleanup(server.shutdown)

    @staticmethod
    def reply(header, body):
        request = json.loads(body)
        return relay.pack_frame(json.dumps({"id": request["id"], "result": {"success": True}}).encode())

    def client(self, host="localhost", token=None, trust=True):
        client = srv.CETcpBridgeClient(host, self.port, self.token if token is None else token,
                                       use_tls=True, ca_file=self.ca if trust else "")
        client.timeout_seconds = 3
        self.addCleanup(client.close)
        return client

    def test_only_authenticated_verified_tls_reaches_pipe(self):
        self.assertFalse(self.client(trust=False).connect())
        self.assertFalse(self.client(host="127.0.0.1").connect())
        self.assertFalse(self.client(token="wrong").connect())
        with socket.create_connection(("127.0.0.1", self.port), timeout=3) as sock:
            sock.sendall(b"not TLS\n")
            try:
                self.assertEqual(sock.recv(10), b"")
            except ConnectionResetError:
                pass
        self.exchange.assert_not_called()
        client = self.client()
        self.assertTrue(client.connect())
        self.assertIn(client.sock.version(), ("TLSv1.2", "TLSv1.3"))
        self.assertEqual(client.send_command("ping"), {"success": True})
        self.exchange.assert_called_once()
        self.errors.assert_not_called()

    def test_unicode_token_and_rejection_are_framed(self):
        with patch.object(relay, "AUTH_TOKEN", "Ω" + self.token):
            self.assertFalse(self.client(token="Ω-wrong").connect())
            self.exchange.assert_not_called()
            self.assertTrue(self.client(token="Ω" + self.token).connect())
            self.errors.assert_not_called()

    def test_missing_and_invalid_auth_frames_are_rejected(self):
        ctx = ssl.create_default_context(cafile=self.ca)
        for payload in (b"{}", b"not-json", b'{"auth_token":"\\ud800"}', b""):
            with socket.create_connection(("127.0.0.1", self.port), timeout=3) as raw:
                with ctx.wrap_socket(raw, server_hostname="localhost") as sock:
                    sock.sendall(struct.pack("<I", len(payload)) + payload)
                    size, = struct.unpack("<I", relay.read_socket_exact(sock, 4))
                    response = json.loads(relay.read_socket_exact(sock, size))
                    self.assertEqual(response["error"]["code"], -32001)
                    self.assertNotIn(self.token, str(response))
        self.exchange.assert_not_called()
        self.errors.assert_not_called()

    def test_invalid_cli_configuration_never_binds(self):
        with tempfile.TemporaryDirectory() as folder, patch.dict(os.environ, {}, clear=True), \
                patch.object(relay, "create_relay_server") as bind:
            empty = Path(folder) / "empty.txt"
            empty.write_text("   \n", encoding="utf-8")
            invalid = Path(folder) / "invalid.txt"
            invalid.write_bytes(b"\xff")
            for args in (["--host", "0.0.0.0"], ["--tls-cert", self.ca], ["--tls-key", self.ca],
                         ["--token-file", str(invalid)], ["--token-file", ""],
                         ["--idle-timeout", "nan"], ["--pipe-timeout", "inf"],
                         ["--token-file", str(empty)], ["--token", ""]):
                with self.subTest(option=args[0]), patch.object(sys, "argv", ["relay", *args]):
                    self.assertEqual(relay.main(), 2)
            bind.assert_not_called()
