"""Our TLS server, against Python and OpenSSL. The program is tls_echo."""
import os
import socket
import ssl
import subprocess
import time

from harness import DATA, DIR, context, free_port, raw, read_exactly, test, wait_for


def connect(port, host="localhost", alpn=None):
    s = socket.create_connection(("127.0.0.1", port), 10)
    return context(alpn).wrap_socket(s, server_hostname=host)


ECHO = None


def echo_port():
    global ECHO
    if ECHO is None:
        port = free_port()
        ECHO = (port, subprocess.Popen([DIR / "bin" / "tls_echo", str(port)], cwd=DIR))
        wait_for(port)
    assert ECHO[1].poll() is None, "tls_echo died"
    return ECHO[0]


def served_name(host, **kw):
    with connect(echo_port(), host, **kw) as s:
        return s.getpeercert()["subject"][0][0][1]


@test("tls")
def verified_echo():
    with connect(echo_port()) as s:
        assert s.version() == "TLSv1.3", s.version()
        s.sendall(b"hello")
        assert read_exactly(s, 5) == b"hello"


@test("tls")
def sni_picks_the_certificate():
    assert served_name("a.test") == "a.test"
    assert served_name("A.TEST") == "a.test"
    assert served_name("y.wild.test") == "*.wild.test"
    assert served_name("x.wild.test") == "x.wild.test"


@test("tls")
def unknown_or_no_sni_gets_the_first_certificate():
    c = context()
    c.check_hostname = False
    for host in ("nowhere.test", "deep.y.wild.test", None):
        with socket.create_connection(("127.0.0.1", echo_port()), 10) as raw:
            with c.wrap_socket(raw, server_hostname=host) as s:
                assert s.getpeercert()["subject"][0][0][1] == "localhost"


@test("tls")
def rsa_certificates():
    assert served_name("rsa.test") == "rsa.test"
    assert served_name("rsa3072.test") == "rsa3072.test"
    out = s_client("-servername", "both.test", "-sigalgs", "rsa_pss_rsae_sha256", hold=0.2)
    assert "RSA-PSS" in out or "rsa_pss" in out.lower(), out
    out = s_client("-servername", "both.test", "-sigalgs", "ecdsa_secp256r1_sha256", hold=0.2)
    assert "ECDSA" in out or "ecdsa" in out, out
    out = s_client("-sigalgs", "rsa_pss_rsae_sha384", hold=0.2)
    assert "alert number 40" in out, out


@test("tls")
def alpn():
    for offer, want in ((["h2", "http/1.1"], "http/1.1"), (["http/1.1"], "http/1.1"), (None, None)):
        with connect(echo_port(), alpn=offer) as s:
            assert s.selected_alpn_protocol() == want
    out = s_client("-alpn", "h2", hold=0.2)
    assert "alert number 120" in out, out  # no_application_protocol


@test("tls")
def tls12_is_refused_by_name():
    c = context()
    c.maximum_version = ssl.TLSVersion.TLSv1_2
    try:
        with socket.create_connection(("127.0.0.1", echo_port()), 10) as raw:
            c.wrap_socket(raw, server_hostname="localhost")
        raise AssertionError("TLS 1.2 was accepted")
    except ssl.SSLError as e:
        assert "protocol version" in str(e).lower().replace("_", " "), e


def handshake_with(split):
    """Handshakes with the client's bytes passed through split(first_flight) -> chunks to send."""
    inc, out = ssl.MemoryBIO(), ssl.MemoryBIO()
    tls = context().wrap_bio(inc, out, server_hostname="localhost")
    raw = socket.create_connection(("127.0.0.1", echo_port()), 10)
    raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    first = True
    while True:
        try:
            tls.do_handshake()
            done = True
        except ssl.SSLWantReadError:
            done = False
        data = out.read()
        for chunk in split(data) if first else [data]:
            raw.sendall(chunk)
        first = False
        if done:
            break
        got = raw.recv(65536)
        assert got, "closed during the handshake"
        inc.write(got)
    tls.write(b"ping")
    raw.sendall(out.read())
    while True:
        try:
            assert tls.read(4) == b"ping"
            raw.close()
            return
        except ssl.SSLWantReadError:
            inc.write(raw.recv(65536))


@test("tls")
def hello_one_byte_at_a_time():
    handshake_with(lambda d: [d[i:i + 1] for i in range(len(d))])


@test("tls")
def hello_split_across_records():
    def split(d):
        body = d[5:]
        parts = [body[:1], body[1:3], body[3:100], body[100:]]
        return [b"".join(b"\x16\x03\x01" + len(p).to_bytes(2, "big") + p for p in parts)]
    handshake_with(split)


def s_client(*args, stdin=b"", timeout=20, hold=1.0):
    p = subprocess.Popen(
        ["openssl", "s_client", "-connect", f"127.0.0.1:{echo_port()}", "-CAfile", str(DATA / "ca.pem"),
         "-servername", "localhost", "-verify_return_error", *args],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    for line in stdin.splitlines(True):
        time.sleep(hold)
        p.stdin.write(line)
        p.stdin.flush()
    time.sleep(hold)
    return p.communicate(timeout=timeout)[0].decode(errors="replace")


@test("tls")
def every_cipher_and_group():
    for cipher in ("TLS_AES_128_GCM_SHA256", "TLS_CHACHA20_POLY1305_SHA256"):
        for group, name in (("X25519", "X25519"), ("P-256", "prime256v1")):
            out = s_client("-groups", group, "-ciphersuites", cipher, stdin=b"over this\nand K\nK\nand after\n", hold=0.3)
            assert f"Cipher is {cipher}" in out and f"{name}, 25" in out and "Verify return code: 0" in out, out
            assert out.count("over this") == 1 and "and after" in out, out


@test("tls")
def hello_retry_request():
    # The client sends a key share for the first group only.
    for groups in ("P-384:X25519", "P-384:P-256"):
        out = s_client("-groups", groups, stdin=b"over retry\n")
        assert "Verify return code: 0" in out and out.count("over retry") == 1, out


@test("tls")
def nothing_in_common():
    for args in (("-groups", "P-384"), ("-ciphersuites", "TLS_AES_256_GCM_SHA384")):
        out = s_client(*args, hold=0.2)
        assert "handshake failure" in out, out


@test("tls")
def key_update():
    out = s_client(stdin=b"K\nafter update\nK\nand again\n")
    assert "KEYUPDATE" in out and "after update" in out and "and again" in out, out


@test("tls")
def a_megabyte_survives():
    data = os.urandom(1 << 20)
    with connect(echo_port()) as s:
        # In step, as Python can't read and write one TLS socket from two threads.
        for at in range(0, len(data), 50000):
            piece = data[at:at + 50000]
            s.sendall(piece)
            assert read_exactly(s, len(piece)) == piece


@test("tls")
def closes_cleanly():
    s = connect(echo_port())
    s.sendall(b"x")
    assert read_exactly(s, 1) == b"x"
    s.unwrap().close()  # Fails unless the server answers with close_notify.


@test("tls")
def keeps_serving_after_garbage():
    # The random one doesn't start like a record, as the rest of that would be waited for.
    for junk in (b"GET / HTTP/1.1\r\n\r\n", b"\x00" * 100, b"\x16\x03\x01\x00\x05\x01\x00\x00\x01\x00", b"\xff" + os.urandom(499)):
        with socket.create_connection(("127.0.0.1", echo_port()), 10) as s:
            s.sendall(junk)
            got = s.recv(100)
            assert got[:3] == b"\x15\x03\x03", got
    verified_echo()


@test("tls")
def curl_verifies():
    # The echo server sends the request back, which curl reads as an HTTP/0.9 answer.
    out = subprocess.run(
        ["curl", "-sS", "-m", "10", "--http0.9", "--cacert", str(DATA / "ca.pem"), "--resolve",
         f"a.test:{echo_port()}:127.0.0.1", f"https://a.test:{echo_port()}/from-curl", "-w", "%{ssl_verify_result}",
         "-m", "3"], capture_output=True, text=True)
    assert "GET /from-curl" in out.stdout, out
