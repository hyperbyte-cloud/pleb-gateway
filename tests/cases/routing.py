"""Rules: what they match, and what they change."""
import re
import socket
import subprocess

from harness import Backend, DIR, Gateway, endpoint, free_port, on_both, test, to


@test("gateway")
def check_command():
    with Gateway({"a": []}, [{"backends": to("a")}], start=False) as g:
        r = g.check()
        assert r.returncode == 0 and r.stdout.strip() == f"{g.path} is good", r
        g.conf["routes"][0]["rules"][0]["bakends"] = []
        g.write()
        r = g.check()
        assert r.returncode == 1 and "routes[0].rules[0].bakends: unknown setting" in r.stdout + r.stderr, r


@test("gateway")
def the_example_is_good():
    r = subprocess.run([DIR / "bin" / "main", "check", "--config", "example.toml"], cwd=DIR, capture_output=True, text=True, timeout=20)
    assert r.returncode == 0, r


@test("gateway")
def two_listeners_of_one_kind():
    a, b = Backend("a"), Backend("b")
    ports = free_port(), free_port()
    routes = [{"name": n, "listeners": [n], "rules": [{"backends": to(n)}]} for n in "ab"]
    doors = [{"name": n, "address": f"127.0.0.1:{p}"} for n, p in zip("ab", ports)]
    with Gateway({"a": [a], "b": [b]}, routes=routes, listeners=doors) as g:
        for name, port in zip("ab", ports):
            g.http = port
            assert g.ask().body == name.encode()


@test("gateway")
def rules_by_method_and_header():
    a, b, c = Backend("a"), Backend("b"), Backend("c")
    rules = [{"backends": to("a")}, {"matches": [{"method": "POST"}, {"path_exact": "/b"}], "backends": to("b")},
             {"matches": [{"headers": {"X-Beta": "1"}, "query": {"v": "2"}}], "backends": to("c")}]
    with Gateway({"a": [a], "b": [b], "c": [c]}, rules) as g:
        for scheme in ("http", "https"):
            assert g.ask(scheme=scheme).body == b"a"
            assert g.ask("POST", scheme=scheme, body=b"").body == b"b"
            assert g.ask(path="/b?x=1", scheme=scheme).body == b"b" and g.ask(path="/b/", scheme=scheme).body == b"a"
            assert g.ask(path="/?v=2", headers={"x-beta": "1"}, scheme=scheme).body == b"c"
            assert g.ask(path="/?v=2", scheme=scheme).body == b"a"


@test("gateway")
def rules_share_out_by_weight():
    a, b = Backend("a"), Backend("b")
    rules = [{"backends": [{"service": "a", "weight": 3}, {"service": "b"}]}]
    with Gateway({"a": [a], "b": [b]}, rules) as g:
        c = g.client()
        got = [g.ask(c=c).body for _ in range(400)]
        assert 250 < got.count(b"a") < 350, got.count(b"a")


@test("gateway")
def no_endpoints_is_500_or_503():
    a = Backend("a")
    rules = [{"matches": [{"path": "/none"}]}, {"matches": [{"path": "/empty"}], "backends": to("empty")},
             {"matches": [{"path": "/zero"}], "backends": to("zero")}, {"backends": to("a")}]
    services = {"a": [a], "empty": [], "zero": {"endpoints": [endpoint(a.port, 0)]}}
    with Gateway(services, rules) as g:
        c = g.client()
        for path, want in (("/none", 500), ("/empty", 503), ("/zero", 503), ("/", 200)):
            assert g.ask(path=path, c=c).status == want, path


@test("gateway")
@on_both
def sets_adds_and_removes_headers(scheme):
    a = Backend("a")
    rules = [{"backends": to("a"),
              "request_headers": {"set": {"X-Set": "new"}, "add": {"X-Add": "2"}, "remove": ["X-Gone"]},
              "response_headers": {"set": {"Content-Type": "text/x"}, "add": {"Set-Cookie": "c=3"}, "remove": ["x-none"]}}]
    with Gateway({"a": [a]}, rules) as g:
        sent = {"x-set": "old", "X-ADD": "1", "x-gone": "1", "X-Stays": "1"}
        r = g.ask(scheme=scheme, path="/cookies", headers=sent)
        got = [(k.lower(), v) for k, v in a.seen[-1][2]]
        assert [v for k, v in got if k == "x-set"] == ["new"] and [v for k, v in got if k == "x-add"] == ["1", "2"], got
        assert not [v for k, v in got if k == "x-gone"] and ("x-stays", "1") in got, got
        assert r.headers.get_all("Set-Cookie") == ["a=1", "b=2", "c=3"], r.headers.items()
        r = g.ask(scheme=scheme)
        assert r.headers.get_all("Content-Type") == ["text/x"] and r.body == b"a", r.headers.items()


@test("gateway")
@on_both
def rewrites_the_path_and_host(scheme):
    a = Backend("a")
    rules = [{"matches": [{"path": "/v1"}, {"path": "/old/v1"}], "backends": to("a"), "rewrite": {"prefix": "/", "host": "inner.test"}},
             {"matches": [{"path": "/one"}], "backends": to("a"), "rewrite": {"path": "/other"}}]
    with Gateway({"a": [a]}, rules) as g:
        c = g.client(scheme)
        for path, want in (("/v1/x?q=/v1", "/x?q=/v1"), ("/v1", "/"), ("/old/v1/y", "/y"), ("/one/two?q", "/other?q")):
            assert g.ask("POST", path, body=b"body", c=c).body == b"body"
            _, target, headers, _ = a.seen[-1]
            get = dict(headers)
            assert target == want and get["X-Forwarded-Host"] == "localhost", a.seen[-1]
            assert get["Host"] == ("localhost" if path[1] == "o" and path[2] == "n" else "inner.test"), a.seen[-1]


@test("gateway")
@on_both
def redirects(scheme):
    rules = [{"redirect": {"scheme": "https", "status": 301}},
             {"matches": [{"path": "/docs"}], "redirect": {"host": "docs.test", "prefix": "/d", "status": 308}}]
    with Gateway({}, rules) as g:
        c = g.client(scheme)
        port = g.http if scheme == "http" else g.https
        for method, path, status, want in (
                ("GET", "/a?b=c", 301, "https://localhost/a?b=c"), ("HEAD", "/", 301, "https://localhost/"),
                ("GET", "/docs/x?y", 308, f"{scheme}://docs.test:{port}/d/x?y")):
            r = g.ask(method, path, host=f"localhost:{port}", c=c)
            assert (r.status, r.headers["Location"]) == (status, want), (r.status, r.headers.items())
            assert r.headers["Connection"] == "keep-alive"
        assert g.ask("POST", "/", body=b"x" * 100000, scheme=scheme).status == 301


@test("gateway")
def refused_requests_in_a_row():
    a = Backend("a")
    rules = [{"matches": [{"path": "/a"}], "backends": to("a")}, {"matches": [{"path": "/r"}], "redirect": {"scheme": "https"}}]
    with Gateway({"a": [a]}, rules) as g:
        with socket.create_connection(("127.0.0.1", g.http), 5) as s:
            one = "GET %s HTTP/1.1\r\nHost: h\r\n\r\n"
            s.sendall("".join(one % p for p in ("/none", "/r/1", "/none", "/a")).encode() + b"GET /r HTTP/1.0\r\n\r\n")
            got = b""
            while (more := s.recv(65536)):
                got += more
        assert re.findall(rb"HTTP/1.1 (\d+)", got) == [b"404", b"302", b"404", b"200", b"400"], got


@test("gateway")
def wildcards_for_one_label():
    a, b = Backend("a"), Backend("b")
    g = Gateway({"a": [a], "b": [b]}, routes=[
        {"name": "one", "hosts": ["*.x.test"], "one_label": True, "rules": [{"backends": [{"service": "a"}]}]},
        {"name": "all", "hosts": ["*.y.test"], "rules": [{"backends": [{"service": "b"}]}]}])
    for host, want in (("a.x.test", b"a"), ("b.a.x.test", 404), ("x.test", 404), ("a.y.test", b"b"), ("b.a.y.test", b"b"), ("y.test", 404)):
        r = g.ask(host=host)
        assert (r.body if r.status == 200 else r.status) == want, (host, r.status, r.body)
