"""Our TLS client, against OpenSSL."""
import pathlib
import random
import select
import socket
import ssl
import subprocess
import threading
import time

from harness import DATA, DIR, free_port, raw, test


class Server:
    """An openssl s_server that shows a page."""

    def __init__(self, chain, *options):
        self.port = free_port()
        file = DATA / f"chain-{chain}"
        self.proc = subprocess.Popen(["openssl", "s_server", "-accept", f"127.0.0.1:{self.port}", "-cert", f"{file}.pem", "-cert_chain", f"{file}.pem",
                                      "-key", f"{file}.key.pem", "-www", *options],
                                     stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        for _ in range(200):
            if f":{self.port:04X} 00000000:0000 0A" in pathlib.Path("/proc/net/tcp").read_text():
                return
            time.sleep(0.02)
        raise RuntimeError("openssl s_server doesn't start")

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.proc.kill()
        self.proc.communicate()


def tls_get(port, name="api.test", roots="roots.pem"):
    r = subprocess.run([DIR / "bin" / "tls_get", str(port), name, DATA / roots], capture_output=True, timeout=20)
    return r.stdout.decode() if r.returncode == 0 else "failed: " + r.stderr.decode()


@test("client")
def trusts_the_right_ones():
    for chain in ("ec", "rsa", "ec-middle", "rsa-middle", "ec-both", "rsa-both", "rsa-sha384", "rsa-sha512", "mixed", "alone", "p384", "p384-middle", "p384-sha384", "p384-sha512", "small"):
        with Server(chain) as s:
            for name in ("api.test", "API.test", "x.some.test", "10.96.0.1", "fd00::1", "fd00:0:0::0:1"):
                got = tls_get(s.port, name)
                assert "200 ok" in got and "TLSv1.3" in got, (chain, name, got)
            for name in ("some.test", "a.b.some.test", "test", "10.96.0.2", "fd00::2", "127.0.0.1"):
                assert f"not for {name}" in tls_get(s.port, name), (chain, name)


@test("client")
def trusts_nobody_else():
    for kind in ("ec", "rsa", "p384"):
        for chain, why in {"gap": "no trusted", "expired": "expired", "early": "not valid yet", "usage": "not for servers", "forged": "no trusted",
                           "deep": "no trusted", "weak": "no trusted", "strange": "not for servers", "false": "no trusted"}.items():
            with Server(f"{kind}-{chain}") as s:
                got = tls_get(s.port)
                assert got.startswith("failed") and why in got, (kind, chain, got)
    with Server("ec") as s:
        assert "no trusted" in tls_get(s.port, roots="ca.pem")


@test("client")
def every_cipher_group_and_question():
    for cipher in ("TLS_AES_128_GCM_SHA256", "TLS_CHACHA20_POLY1305_SHA256"):
        for group in ("X25519", "P-256"):
            for more in ((), ("-verify", "1")):
                with Server("rsa", "-ciphersuites", cipher, "-groups", group, *more) as s:
                    got = tls_get(s.port)
                    assert cipher in got, (cipher, group, more, got)
    for options, why in ((("-ciphersuites", "TLS_AES_256_GCM_SHA384"), "alert 40"), (("-groups", "P-384"), "alert 40"), (("-tls1_2",), "alert 70")):
        with Server("ec", *options) as s:
            got = tls_get(s.port)
            assert got.startswith("failed") and why in got, (options, got)


@test("client")
def pieces_and_damaged_answers():
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    c.load_cert_chain(DATA / "chain-ec.pem", DATA / "chain-ec.key.pem")
    for whole in (True, False):
        with socket.create_server(("127.0.0.1", 0)) as door:
            run = subprocess.Popen([DIR / "bin" / "tls_get", str(door.getsockname()[1]), "api.test", DATA / "roots.pem"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            raw = door.accept()[0]
            with c.wrap_socket(raw, server_side=True) as conn:
                assert conn.recv(100).startswith(b"GET / ")
                sizes = [1, 2, 16384, 16385, 100000, 3]
                for n in sizes:
                    conn.sendall(b"x" * n)
                    time.sleep(0.02)
                if whole:
                    conn.settimeout(0.5)
                    try:
                        conn.unwrap()
                    except OSError:
                        pass
        out, why = run.communicate(timeout=10)
        # Without a goodbye, somebody may have cut the answer short.
        assert (out.strip() == b"x" * sum(sizes)) if whole else (out == b"" and b"closed the connection" in why), (len(out), why)
    rnd = random.Random(7)
    with Server("ec") as s:
        for _ in range(150):
            # A server in between that damages one byte.
            port, at = free_port(), rnd.randrange(1300)
            door = socket.create_server(("127.0.0.1", port))

            def between():
                a, _ = door.accept()
                b = socket.create_connection(("127.0.0.1", s.port))
                seen = 0
                with a, b:
                    while True:
                        for side in select.select([a, b], [], [], 5)[0] or [None]:
                            data = bytearray(side.recv(65536)) if side else b""
                            if not data:
                                return
                            if side is b:
                                if seen <= at < seen + len(data):
                                    data[at - seen] ^= 1 << rnd.randrange(8)
                                seen += len(data)
                            (b if side is a else a).sendall(data)

            t = threading.Thread(target=lambda: suppress(between), daemon=True)
            t.start()
            got = tls_get(port)
            door.close()
            assert got.startswith("failed: ") and "Pleb" not in got or at >= 1000, (at, got)


def suppress(f):
    try:
        f()
    except OSError:
        pass
