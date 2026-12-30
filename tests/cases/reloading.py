"""Reading the settings again, and stopping."""
import concurrent.futures
import json
import pathlib
import random
import shutil
import signal
import socket
import ssl
import subprocess
import tempfile
import threading
import time

from harness import (
    BIG, Backend, CERTIFICATES, DATA, DIR, Gateway, HEALTH, endpoint, free_port, listeners, on_both, raw, soon,
    test, to,
)


@test("gateway")
@on_both
def reload_changes_routes(scheme):
    a, b = Backend("a", keep=True), Backend("b", keep=True)
    with Gateway({"a": [a], "b": [b]}, [{"backends": to("a")}]) as g:
        c = g.client(scheme)
        assert g.ask(c=c).body == b"a"
        g.conf["routes"][0]["rules"][0]["backends"] = to("b")
        g.reload()
        assert g.ask(c=c).body == b"b" and g.ask(scheme=scheme).body == b"b"


@test("gateway")
@on_both
def reload_finishes_what_was_begun(scheme):
    a = Backend("a")
    with Gateway({"a": [a]}, [{"backends": to("a")}]) as g:
        c = g.client(scheme)
        c.request("GET", "/big", headers={"Host": "localhost"})
        r = c.getresponse()
        got = r.read(1000)
        g.reload(services={"other": {"endpoints": []}}, routes=[{"name": "new", "rules": [{"redirect": {"scheme": "https"}}]}])
        assert g.ask(scheme=scheme).status == 302
        assert got + r.read() == BIG
        assert g.ask(c=c).status == 302


@test("gateway")
def a_broken_file_changes_nothing():
    a = Backend("a")
    with Gateway({"a": [a]}, [{"backends": to("a")}]) as g:
        good = g.path.read_text()
        for text, want in ((good[:len(good) // 2], "not valid JSON"), (good.replace('"rules"', '"rulez"'), "routes[0].rulez: unknown setting"),
                           (good.replace("default.pem", "none.pem"), "cannot read"), ("", "not valid JSON")):
            g.path.write_text(text)
            line = g.reload_as_is("reload refused: ")
            assert want in line and g.ask().body == b"a" and g.ask(scheme="https").body == b"a", line
        g.path.unlink()
        g.reload_as_is("reload refused: config: cannot read")
        assert g.ask().body == b"a"
        g.reload()


@test("gateway")
def reload_reads_certificates_again():
    a = Backend("a")
    with Gateway({"a": [a]}, [{"backends": to("a")}]) as g:
        folder = pathlib.Path(g.folder)
        for kind in ("pem", "key.pem"):
            shutil.copy(DATA / f"default.{kind}", folder / f"cert.{kind}")
        g.reload(certificates=[{"cert": str(folder / "cert.pem"), "key": str(folder / "cert.key.pem")}])
        c = g.client("https")
        assert g.ask(c=c).body == b"a"
        for kind in ("pem", "key.pem"):
            shutil.copy(DATA / f"a.{kind}", folder / f"cert.{kind}")

        def names():
            unchecked = ssl.create_default_context()
            unchecked.check_hostname, unchecked.verify_mode = False, ssl.CERT_NONE
            with socket.create_connection(("127.0.0.1", g.https), 5) as raw, unchecked.wrap_socket(raw) as s:
                return s.getpeercert(True)
        before = names()
        g.reload_as_is()
        assert names() != before and g.ask(c=c).body == b"a"


@test("gateway")
def reload_opens_and_closes_listeners():
    a = Backend("a")
    with Gateway({"a": [a]}, [{"backends": to("a")}]) as g:
        old, new = g.conf["listeners"], free_port()
        c = g.client()
        assert g.ask(c=c).headers["Connection"] == "keep-alive"
        with socket.create_server(("127.0.0.1", 0)) as taken:
            other = free_port()
            g.reload("reload refused: cannot listen on", listeners=old + [
                {"name": "x", "address": f"127.0.0.1:{other}"}, {"name": "y", "address": "127.0.0.1:%d" % taken.getsockname()[1]}])
            try:
                socket.create_connection(("127.0.0.1", other), 2).close()
                raise AssertionError("half of a refused reload is in use")
            except ConnectionRefusedError:
                pass
        assert g.ask(c=c).body == b"a"
        g.reload(listeners=[{"name": "new", "address": f"127.0.0.1:{new}"}, old[1]])
        assert g.ask(c=c).headers["Connection"] == "close"
        try:
            socket.create_connection(("127.0.0.1", g.http), 2).close()
            raise AssertionError("the old listener is still open")
        except ConnectionRefusedError:
            pass
        assert g.ask(scheme="https").body == b"a"
        first, g.http = g.http, new
        assert g.ask().body == b"a"
        # The same address again, and with the other protocol.
        g.reload(listeners=[{"name": "new", "address": f"127.0.0.1:{new}", "protocol": "https"}, {"name": "old", "address": f"127.0.0.1:{first}"}])
        g.http, g.https = first, new
        assert g.ask().body == b"a" and g.ask(scheme="https").body == b"a"


@test("gateway")
def reload_keeps_backend_connections():
    a, b = Backend("a", keep=True), Backend("b", keep=True)
    with Gateway({"a": [a], "b": [b]}, [{"matches": [{"path": "/b"}], "backends": to("b")}, {"backends": to("a")}]) as g:
        c = g.client()
        for _ in range(3):
            assert g.ask(c=c).body == b"a" and g.ask(path="/b", c=c).body == b"b"
        assert (a.connections, b.connections) == (1, 1)
        del g.conf["services"]["b"]
        g.reload(routes=[{"name": "all", "rules": [{"backends": to("a")}]}])
        assert g.ask(c=c).body == b"a" and a.connections == 1
        time.sleep(0.2)
        assert b.closed == 1, "the connection to a backend that is gone stays open"


@test("gateway")
def files_are_not_watched():
    a, b = Backend("a"), Backend("b")
    with Gateway({"a": [a], "b": [b]}, [{"backends": to("a")}]) as g:
        g.conf["routes"][0]["rules"][0]["backends"] = to("b")
        g.write()
        end = time.time() + 3
        while time.time() < end:
            assert g.ask().body == b"a"
            time.sleep(0.05)
        g.reload_as_is()
        assert g.ask().body == b"b"


@test("gateway")
def a_hundred_reloads_under_load():
    a, b = Backend("a", keep=True), Backend("b", keep=True)
    with Gateway({"x": [a]}, [{"backends": to("x")}]) as g:
        done, bad, count = threading.Event(), [], [0]

        def load(scheme, kept):
            c = g.client(scheme)
            while not done.is_set():
                try:
                    r = g.ask("GET" if kept else "POST", scheme=scheme, body=None if kept else b"x", c=c if kept else None)
                    if r.status != 200 or r.body not in (b"a", b"b", b"x"):
                        bad.append((r.status, r.body))
                    count[0] += 1
                except Exception as e:
                    bad.append(repr(e))
                    c = g.client(scheme)
        threads = [threading.Thread(target=load, args=(s, k)) for s in ("http", "https") for k in (True, False) for _ in range(3)]
        for t in threads:
            t.start()
        for i in range(100):
            ends = [[a], [b], [a, b]][i % 3]
            g.reload(services={"x": {"endpoints": [endpoint(e.port) for e in ends]}})
        done.set()
        for t in threads:
            t.join()
        assert not bad and count[0] > 500, (count[0], len(bad), bad[:5])


@test("gateway")
def damaged_settings_stop_nothing():
    rnd = random.Random(11)
    a = Backend("a", keep=True)
    example = (DIR / "example.toml").read_text().replace("testdata/", str(DATA) + "/")
    full = json.dumps({"listeners": listeners(1, 2), "certificates": CERTIFICATES, "admin": {"address": "[::1]:9"}, "log": {"access": "off"},
                       "services": {"a": {"endpoints": [endpoint(a.port)], "health": HEALTH}},
                       "routes": [{"name": "r", "hosts": ["*.x.test"], "rules": [
                           {"matches": [{"path": "/a", "method": "GET", "headers": {"a": "b"}, "query": {"c": "d"}}], "backends": to("a"), "retry": {"on": [503]},
                            "request_headers": {"set": {"x": "\u00e9"}, "remove": ["y"]}, "rewrite": {"prefix": "/b"}, "timeouts": {"request_ms": 5}},
                           {"redirect": {"port": 81, "path": "/"}}]}]})
    with tempfile.TemporaryDirectory() as folder:
        def one(job):
            i, text = job
            path = pathlib.Path(folder) / f"{i}{'.toml' if i % 2 else '.json'}"
            path.write_bytes(text)
            r = subprocess.run([DIR / "bin" / "main", "check", "--config", str(path)], capture_output=True, timeout=20)
            return r.returncode, r.stdout + r.stderr, text
        jobs = []
        for i in range(1500):
            b = bytearray((example if i % 2 else full).encode())
            for _ in range(rnd.randint(1, 4)):
                at = rnd.randrange(len(b))
                b[at:at + rnd.choice([0, 1, 1, 5])] = rnd.choice([b"", b"\xff", b"\x00", b"{", b"}", b"[", b"]", b'"', b"=", b"\n", b"-", b"9999999999999999", b"null", b"\xc3\xa9"])
            jobs.append((i, bytes(b)))
        with concurrent.futures.ThreadPoolExecutor(12) as pool:
            for status, said, text in pool.map(one, jobs):
                assert status in (0, 1) and (b" is good" in said or b"config: " in said), (status, said, text)


@test("gateway")
def watches_its_file():
    a, b = Backend("a"), Backend("b")
    g = Gateway({"a": [a], "b": [b]}, [{"backends": [{"service": "a"}]}], options=["--watch"])
    assert g.ask().body == b"a"

    def change(service):
        g.conf["routes"][0]["rules"][0]["backends"][0]["service"] = service
        part = g.path.with_suffix(".part")
        part.write_text(json.dumps(g.conf))
        part.rename(g.path)
    change("b")
    soon(lambda: g.ask().body == b"b")
    change("nowhere")
    soon(lambda: "reload refused" in g.said())
    assert g.ask().body == b"b"
    change("a")
    soon(lambda: g.ask().body == b"a")
    said = g.said()
    time.sleep(0.6)
    assert g.said() == said, "reloads without a change"


@test("gateway")
def drains_when_told_to_stop():
    a = Backend("a")
    g = Gateway({"a": [a]}, [{"backends": [{"service": "a"}]}], timeouts={"drain_ms": 1500})
    for scheme in ("http", "https"):
        c = g.client(scheme)
        assert "Connection" not in g.ask(c=c).headers or g.ask(c=c).headers["Connection"] != "close"
        g.kept = getattr(g, "kept", []) + [c]
    start = time.time()
    # A broken file is no reason to forget about the clients.
    g.path.write_text("{")
    g.proc.send_signal(signal.SIGTERM)
    time.sleep(0.3)
    for c in g.kept:
        r = g.ask(c=c)
        assert r.status == 200 and r.headers["Connection"] == "close", r.headers
    while time.time() - start < 1.2:
        r = g.ask()
        assert r.status == 200 and r.headers["Connection"] == "close", r.headers
    assert g.proc.wait(5) == 0 and 1.4 < time.time() - start < 3.5, time.time() - start


@test("gateway")
def takes_more_connections_than_files_at_first():
    a = Backend("a")
    g = Gateway({"a": [a]}, [{"backends": [{"service": "a"}]}], files=64)
    kept = [g.client() for _ in range(300)]
    for c in kept:
        assert g.ask(c=c).status == 200
    for c in kept:
        assert g.ask(c=c).status == 200
        c.close()
