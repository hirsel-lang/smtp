"""Run the packed SMTP example against aiosmtpd and a loopback protocol peer."""

import hashlib
import queue
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
from contextlib import ExitStack
from email import policy
from email.parser import BytesParser
from pathlib import Path

from aiosmtpd.controller import Controller
from aiosmtpd.smtp import AuthResult, LoginPassword

HOST = "127.0.0.1"
NAME = "submission.test"
# Test-only credentials for the loopback peers below.
USER = b"tim"
PASSWORD = 'correct "horse" \\ battery+/= staple'
WRONG_PASSWORD = "incorrect horse"


def certificates(work):
    def openssl(*args):
        subprocess.run(
            ["openssl", *args],
            cwd=work,
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )

    openssl(
        "req", "-x509", "-newkey", "rsa:2048", "-noenc", "-days", "2",
        "-keyout", "ca.key", "-out", "ca.pem", "-subj", "/CN=SMTP CI root",
        "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign",
    )
    openssl(
        "req", "-new", "-newkey", "rsa:2048", "-noenc", "-keyout", "leaf.key",
        "-out", "leaf.csr", "-subj", f"/CN={NAME}",
    )
    (work / "leaf.ext").write_text(
        f"subjectAltName=DNS:{NAME}\n"
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth\n",
        encoding="ascii",
    )
    openssl(
        "x509", "-req", "-in", "leaf.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
        "-CAcreateserial", "-out", "leaf.pem", "-days", "2", "-extfile", "leaf.ext",
    )
    return (work / "ca.pem").read_text(encoding="ascii")


def listen():
    s = socket.socket()
    s.bind((HOST, 0))
    s.listen()
    s.settimeout(15)
    return s


class Delivery:
    def __init__(self):
        self.inbox = queue.Queue()

    async def handle_DATA(self, server, session, envelope):
        self.inbox.put(
            (envelope.mail_from, envelope.rcpt_tos, envelope.mail_options, envelope.original_content)
        )
        return "250 queued as fixture"


class Credentials:
    def __init__(self):
        self.attempts = queue.Queue()

    def __call__(self, server, session, envelope, mechanism, auth_data):
        accepted = (
            isinstance(auth_data, LoginPassword)
            and auth_data.login == USER
            and auth_data.password == PASSWORD.encode("ascii")
        )
        self.attempts.put((mechanism, accepted))
        # Unhandled, so that aiosmtpd answers a refusal with its own 535.
        return AuthResult(success=accepted, handled=False)


def live_server(stack, context, implicit=False):
    with listen() as reservation:
        port = reservation.getsockname()[1]
    handler = Delivery()
    credentials = Credentials()
    # aiosmtpd tracks only STARTTLS, so the implicit listener cannot require it for AUTH.
    options = {"ssl_context": context, "auth_require_tls": False} if implicit else {
        "tls_context": context, "require_starttls": True
    }
    server = Controller(handler, hostname=HOST, port=port, decode_data=False,
                        authenticator=credentials, auth_required=True, **options)
    server.start()
    stack.callback(server.stop)
    return server.port, handler.inbox, credentials.attempts


def verify_mime(wire, eight_bit):
    pieces = wire.split(b"\r\n")
    assert pieces[-1] == b"" and all(
        b"\r" not in line and b"\n" not in line and len(line) <= 998 for line in pieces
    )
    mail = BytesParser(policy=policy.default).parsebytes(wire)
    assert not mail.defects, mail.defects
    assert str(mail["Subject"]) == "é" * 20 + "界" + " café" * 20
    assert str(mail["From"]) == "Expéditeur <from@example.net>"
    assert str(mail["To"]) == "Destinataire <to@example.net>"
    assert str(mail["Date"]) == "Thu, 01 Jan 1970 00:00:00 +0000"
    assert str(mail["X-Fixture"]) == "interop"
    assert re.fullmatch(r"<[a-f0-9]{64}@example\.net>", str(mail["Message-ID"]))
    assert mail.get_content_type() == "multipart/mixed"
    alternative, attachment = list(mail.iter_parts())
    assert alternative.get_content_type() == "multipart/alternative"
    text, html = list(alternative.iter_parts())
    assert text.get_content_type() == "text/plain"
    assert text.get_content() == "café\r\n.\r\n..\r\nfinal\r\n"
    assert html.get_content_type() == "text/html"
    assert html.get_content() == "<p>café</p>\r\n"
    for part in (text, html):
        assert part["Content-Transfer-Encoding"] == ("8bit" if eight_bit else "quoted-printable")
        if not eight_bit:
            assert all(len(line) <= 76 for line in part.get_payload().splitlines())
    assert attachment.get_filename() == "café.bin"
    assert attachment.get_content_type() == "application/octet-stream"
    assert attachment["Content-Transfer-Encoding"] == "base64"
    assert attachment.get_payload(decode=True) == bytes(range(100))
    assert [len(line) for line in attachment.get_payload().splitlines() if line] == [76, 60]
    for container in (mail, alternative):
        marker = container.get_boundary().encode("ascii")
        assert len(marker) <= 70
        assert all(marker not in part.as_bytes(policy=policy.SMTP) for part in container.iter_parts())
    return mail["Message-ID"]


def refusal_peer(listener, received, buffered):
    try:
        sock, _ = listener.accept()
        with sock, sock.makefile("rb") as commands:
            sock.settimeout(12)
            sock.sendall(b"220 fixture\r\n")
            assert commands.readline() == b"EHLO client.test\r\n"
            extensions = b"250-fixture\r\n250 STARTTLS\r\n"
            if buffered:
                sock.sendall(extensions + b"!")
            else:
                sock.sendall(extensions)
                assert commands.readline() == b"STARTTLS\r\n"
                sock.sendall(b"220 ready\r\n!")
            try:
                tail = commands.read(1)
            except ConnectionResetError:
                tail = b""
            assert tail == b"", "client sent bytes after an unsolicited octet"
    except Exception as error:
        received.put(error)
    else:
        received.put(None)


def main(package, work, store):
    work.mkdir(parents=True, exist_ok=True)
    pem = certificates(work)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(work / "leaf.pem", work / "leaf.key")
    binary = work / "submit"
    with ExitStack() as stack:
        starttls_port, starttls_inbox, starttls_auth = live_server(stack, context)
        implicit_port, implicit_inbox, implicit_auth = live_server(stack, context, implicit=True)
        buffered_peer = stack.enter_context(listen())
        unread_peer = stack.enter_context(listen())
        ports = [starttls_port, implicit_port, buffered_peer.getsockname()[1],
                 unread_peer.getsockname()[1]]
        digest = hashlib.sha256(pem.encode("ascii")).hexdigest()
        connect = [f"Connect {HOST}/32 {port}-{port}" for port in ports]
        tls = [f"Tls {NAME} {port}-{port} Roots=sha256:{digest}" for port in ports]
        subprocess.run(
            ["hirsel", "build", str(package), "--frozen", "--package-store", str(store), "--set", "build.root_limit=67108864",
             "--grant", "Net=" + ";".join(connect + tls), "--grant", "Clock",
             "--grant", "Stdout",
             "--grant", f"Secret:password=file:password.key tls_send({NAME})",
             "--grant", f"Secret:wrong=file:wrong.key tls_send({NAME})",
             "-o", str(binary)],
            check=True,
        )
        secrets = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        for name, value in [("password.key", PASSWORD), ("wrong.key", WRONG_PASSWORD)]:
            (secrets / name).write_text(value)

        def run(*args):
            proc = subprocess.run([binary.resolve(), *args], capture_output=True, timeout=15,
                                  cwd=secrets, env={})
            if proc.returncode != 0:
                raise AssertionError(f"{args[0]} exited {proc.returncode}: {proc.stderr!r}")
            return proc.stdout

        seven = run("emit-7bit")
        eight = run("emit-8bit")
        assert verify_mime(seven, False) == verify_mime(eight, True)
        for mode, mechanism, port, inbox, attempts in [
            ("starttls-plain", "PLAIN", starttls_port, starttls_inbox, starttls_auth),
            ("starttls-login", "LOGIN", starttls_port, starttls_inbox, starttls_auth),
            ("implicit-plain", "PLAIN", implicit_port, implicit_inbox, implicit_auth),
            ("implicit-login", "LOGIN", implicit_port, implicit_inbox, implicit_auth),
        ]:
            run(mode, str(port), pem)
            assert attempts.get(timeout=1) == (mechanism, True), f"{mode} did not authenticate"
            sender, recipients, opts, received = inbox.get(timeout=1)
            assert (sender, recipients) == ("from@example.net", ["to@example.net"])
            assert opts == [f"SIZE={len(eight)}", "BODY=8BITMIME"], opts
            assert received == eight, f"{mode} changed MIME bytes after dot unstuffing"
        run("wrong-password", str(starttls_port), pem)
        assert starttls_auth.get(timeout=1) == ("PLAIN", False)
        assert starttls_inbox.empty() and starttls_auth.empty()
        for mode, sock in [("buffered-refusal", buffered_peer), ("unread-refusal", unread_peer)]:
            result = queue.Queue()
            thread = threading.Thread(target=refusal_peer,
                                      args=(sock, result, mode == "buffered-refusal"))
            thread.start()
            try:
                run(mode, str(sock.getsockname()[1]), pem)
            finally:
                thread.join(timeout=16)
            outcome = result.get(timeout=1)
            if outcome is not None:
                raise outcome
    print("MIME parse, STARTTLS, implicit TLS, AUTH PLAIN and LOGIN, and refusals passed")


if __name__ == "__main__":
    main(Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3]))
