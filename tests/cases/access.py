"""Who may come in, and how much."""
import collections
import http.client
import http.server
import pathlib
import re
import threading
import time

from harness import (
    Backend, DATA, Frames, Gateway, Portal, Secure, ask, basic, client, endpoint, log_lines, over_tls, soon, test,
    to, user,
)


@test("gateway")
def who_may_come_in():
    a = Backend("a", keep=True)
    rules = [{"matches": [{"path": "/in"}], "allow": ["203.0.113.0/24", "2001:db8::/32"], "backends": to("a")},
             {"matches": [{"path": "/out"}], "deny": ["203.0.113.7"], "backends": to("a")},
             {"matches": [{"path": "/both"}], "allow": ["203.0.113.0/24"], "deny": ["203.0.113.7"], "backends": to("a")},
             {"matches": [{"path": "/me"}], "allow": ["127.0.0.1"], "backends": to("a")}, {"backends": to("a")}]
    with Gateway({"a": [a]}, rules, log={"access": "json"}, clients={"proxies": ["127.0.0.1"]}) as g:
        for scheme in ("http", "https"):
            c = g.client(scheme)
            for path, client, want in (("/in", "203.0.113.7", 200), ("/in", "2001:db8::5", 200), ("/in", "198.51.100.1", 403), ("/out", "203.0.113.7", 403), ("/out", "203.0.113.8", 200),
                                       ("/both", "203.0.113.7", 403), ("/both", "203.0.113.8", 200), ("/both", "8.8.8.8", 403), ("/", "8.8.8.8", 200), ("/in/x", "8.8.8.8", 403)):
                assert g.ask(path=path, c=c, headers={"X-Forwarded-For": client}).status == want, (path, client)
            assert g.ask(path="/me", c=c).status == 200 and g.ask(path="/in", c=c).status == 403
        seen = len(a.seen)
        assert g.ask(path="/in", method="POST", body=b"x" * 100000).status == 403 and len(a.seen) == seen
        soon(lambda: any(x["status"] == 403 and x["problem"] == "the client is not allowed" and x["client"] == "8.8.8.8" for x in log_lines(g)))
    for bad in (["10.0.0.0/33"], ["here"], []):
        g = Gateway({"a": [a]}, [{"allow": bad, "backends": to("a")}], start=False)
        r = g.check()
        assert r.returncode and "routes[0].rules[0].allow: " in r.stderr, r.stderr


@test("gateway")
def bodies_have_a_limit():
    a, b = Secure(said="a"), Backend("b", keep=True)
    rules = [{"matches": [{"path": "/small"}], "body_bytes": 1000, "backends": to("a")}, {"matches": [{"path": "/b"}], "body_bytes": 1000, "backends": to("b")}, {"backends": to("a")}]
    with Gateway({"a": over_tls(a), "b": [b]}, rules, log={"access": "json"}) as g:
        for scheme in ("http", "https"):
            for size, want in ((0, 200), (1000, 200), (1001, 413), (5000000, 413)):
                r = g.ask(path="/small", scheme=scheme, method="POST", body=b"x" * size)
                assert r.status == want, (scheme, size, r.status)
            assert g.ask(path="/", scheme=scheme, method="POST", body=b"x" * 5000000).status == 200
            # Nobody says how long it is.
            for size, bad in ((1000, False), (1001, True), (300000, True)):
                pieces = [b"y" * 500] * (size // 500) + ([b"y" * (size % 500)] if size % 500 else [])
                c = g.client(scheme)
                c.request("POST", "/b", body=iter(pieces), headers={"Host": "h", "Transfer-Encoding": "chunked"}, encode_chunked=True)
                status = c.getresponse().status
                assert (status == 413) == bad, (scheme, size, status)
        for tls in (False, True):
            f = Frames(g, tls=tls)
            for n, (path, pieces, bad) in enumerate((("/b", [500, 500], False), ("/b", [500, 501], True), ("/b", [900] * 40, True), ("/small", [600, 600], True), ("/b", [10], False))):
                f.ask(2 * n + 1, path, "POST", end=False)
                for i, size in enumerate(pieces):
                    f.send(0, int(i == len(pieces) - 1), 2 * n + 1, b"z" * size)
                got = f.answer(2 * n + 1)
                assert isinstance(got, tuple) and got[1].startswith(b"413") == bad, (tls, path, pieces, got)
        soon(lambda: any(x["status"] == 413 and x["problem"] == "the request body is too large" for x in log_lines(g)))


@test("gateway")
def passwords():
    a = Backend("a", keep=True)
    file = DATA / "users"
    file.write_text("# who may come in\n\n" + user("ann", "open sesame") + user("bob", "p\u00e4ss:w\u00f6rd") + user("carl", "third", 0) + user("ann", "second entry"))
    rules = [{"matches": [{"path": "/open"}], "backends": to("a")}, {"password": {"file": str(file), "realm": "The back room"}, "backends": to("a")}]
    with Gateway({"a": [a]}, rules, log={"access": "json"}) as g:
        for scheme in ("http", "https"):
            c = g.client(scheme)
            r = g.ask(c=c)
            assert r.status == 401 and r.headers["WWW-Authenticate"] == 'Basic realm="The back room", charset="UTF-8"', r.headers
            for name, word in (("ann", "open sesame"), ("bob", "p\u00e4ss:w\u00f6rd"), ("carl", "third")):
                for _ in range(2):
                    r = g.ask(c=c, headers=basic(name, word) | {"X-Mine": "1"})
                    assert r.status == 200 and "authorization" not in [k.lower() for k, _ in a.seen[-1][2]], (name, r.status)
            seen = len(a.seen)
            for name, word in (("ann", "open sesame "), ("ann", ""), ("ann", "second entry"), ("bob", "open sesame"), ("dora", "open sesame"), ("", ""), ("ANN", "open sesame"), ("ann", "x" * 2000)):
                assert g.ask(c=c, headers=basic(name, word)).status == 401, (name, word)
            for junk in ("Basic", "Basic ", "Basic !!!!", "Basic YW5u", "Bearer abc", "basic", "", "Basic " + "A" * 3000):
                assert g.ask(c=c, headers={"Authorization": junk}).status == 401, junk
            assert len(a.seen) == seen
            assert g.ask(c=c, path="/open").status == 200
            assert g.ask(scheme=scheme, method="POST", body=b"x" * 100000).status == 401
        f = Frames(g)
        f.ask(1)
        assert f.answer(1)[1].startswith(b"401")
        f.ask(3, more=[("authorization", basic("ann", "open sesame")["Authorization"])])
        assert f.answer(3)[1] == b"a"
        # A new password counts from the reload on, and the old one no more.
        file.write_text(user("ann", "changed"))
        assert g.ask(headers=basic("ann", "open sesame")).status == 200
        g.reload()
        assert [g.ask(headers=basic("ann", x)).status for x in ("open sesame", "changed")] == [401, 200]
        # Guessing keeps nobody else waiting, and is not taken in without end.
        file.write_text(user("ann", "open sesame", 12))
        g.reload()
        got = collections.Counter()

        def guess(n):
            try:
                got[g.ask(headers=basic("ann", f"guess {n}")).status] += 1
            except (OSError, http.client.HTTPException):  # The test is over.
                pass
        threads = [threading.Thread(target=guess, args=(n,), daemon=True) for n in range(60)]
        for t in threads:
            t.start()
        time.sleep(0.3)
        slowest = 0
        for _ in range(300):
            start = time.time()
            assert g.ask(path="/open").status == 200
            slowest = max(slowest, time.time() - start)
        assert slowest < 0.25 and got[503] > 10, (slowest, got)
    for text, why in (("ann", "line 1: want a name"), ("ann:secret", "line 1: want a hash"), ("\n:x", "line 2: want a name"), ("", "there is nobody in it"), ("ann:{SHA}5en6G6MezRroT3XKqkdPOmY/BfQ=", "want a hash"),
                      (user("a", "b").strip() + "x", "want a hash")):
        file.write_text(text)
        g = Gateway({"a": [a]}, rules, start=False)
        r = g.check()
        assert r.returncode and why in r.stderr and "rules[1].password.file" in r.stderr, (text, r.stderr)


@test("gateway")
def no_way_around_a_path():
    a, b = Backend("admin", keep=True), Backend("open", keep=True)
    (DATA / "users").write_text(user("ann", "open sesame"))
    guard = {"password": {"file": str(DATA / "users")}}
    rules = [{"matches": [{"path": "/admin"}], "backends": to("a")} | guard, {"matches": [{"path": "/admin/health"}], "backends": to("b")}, {"backends": to("b")}]
    ways = ["/admin", "/admin/", "/admin/x", "//admin", "/x/../admin", "/./admin", "/%61dmin", "/%61%64min/x", "/x/%2e%2e/admin", "/x/..%2fadmin", "/x%2f..%2fadmin", "/admin%2f", "/admin;x", "/;x/admin", "/x/..;/admin",
            "/x\\..\\admin", "/x%5c..%5cadmin", "/%2fadmin", "/%2F%2Fadmin", "/../admin", "/admin/health/../x", "/admin/health/..%2fx", "/admin/health%2f..", "/admin//health", "/admin/%2e", "/admin/..%2fx", "/admin/x/..%2f..%2fy"]
    with Gateway({"a": [a], "b": [b]}, rules, log={"access": "json"}) as g:
        for scheme in ("http", "https"):
            c = g.client(scheme)
            for path in ways:
                r = g.ask(path=path, c=c)
                assert r.status in (400, 401), (path, r.status, r.body)
            assert not a.seen
            # What is the same is passed on in the usual form.
            for path, there in (("/x/../admin/%7eann?q=/../%61", "/admin/~ann?q=/../%61"), ("/admin/./x/", "/admin/x/")):
                assert g.ask(path=path, c=c, headers=basic("ann", "open sesame")).body == b"admin" and a.seen[-1][1] == there, a.seen[-1]
            # Everybody else may write what they like, as long as it leads nowhere else.
            for path in ("/@npm%2fpackage", "/a//b", "/a;v=1/b", "/projects/a%2Fb/files/x%2Fy.txt", "/adminx", "/admin/health", "/caf%C3%A9", "/%", "/a%20b", "/.well-known/x", "/a..b", "/a%5cb"):
                assert g.ask(path=path, c=c).body == b"open" and b.seen[-1][1] == path, (path, b.seen[-1])
            a.seen.clear()
        f = Frames(g)
        for n, path in enumerate(ways):
            f.ask(2 * n + 1, path)
            got = f.answer(2 * n + 1)
            assert isinstance(got, tuple) and got[1][:3] in (b"400", b"401"), (path, got)
        assert not a.seen
        soon(lambda: any(x["problem"] == "the path can be read in two ways" for x in log_lines(g)))


@test("gateway")
def login_services():
    a, portal = Backend("a", keep=True), Portal()
    login = {"service": "portal", "path": "/api/verify?x=1", "headers": ["Remote-User", "Remote-Groups"]}
    rules = [{"login": login, "backends": to("a"), "response_headers": {"set": {"X-Ours": "1"}}}]
    services = {"a": [a], "portal": {"endpoints": [endpoint(portal.port)]}}
    good = {"Cookie": "session=good"}
    with Gateway(services, rules, log={"access": "off"}) as g:
        for scheme in ("http", "https"):
            for body in (b"", b"welcome" * 3000):
                portal.body = body
                c = g.client(scheme)
                for method, data in (("GET", None), ("POST", b"y" * 200000), ("HEAD", None), ("GET", None)):
                    r = g.ask(method, "/x/y?z=%20", c=c, scheme=scheme, body=data, headers=good | {"Remote-User": "root", "remote-groups": "all", "X-Original-URL": "lie", "Other": "2"})
                    assert r.status in (200, 501) and r.headers["Set-Cookie"] == "session=good; renewed" and r.headers["X-Ours"] == "1", (method, r.status, r.headers)
                    there = [(k.lower(), v) for k, v in a.seen[-1][2]]
                    assert [v for k, v in there if k.startswith("remote-")] == ["ann", "admins,users"] and ("other", "2") in there and "x-secret" not in dict(there), there
                    path, asked = portal.seen[-1]
                    assert path == "/api/verify?x=1" and asked["X-Original-URL"] == f"{scheme}://localhost/x/y?z=%20" and asked["X-Original-Method"] == asked["X-Forwarded-Method"] == method, asked
                    assert asked["X-Forwarded-Uri"] == "/x/y?z=%20" and asked["Host"] == asked["X-Forwarded-Host"] == "localhost" and asked["X-Forwarded-Proto"] == scheme and asked["X-Real-IP"] == "127.0.0.1"
                    assert "Content-Length" not in asked and "Transfer-Encoding" not in asked and asked["Cookie"] == "session=good"
                seen = len(a.seen)
                for method, data in (("GET", None), ("HEAD", None), ("GET", None), ("POST", b"y" * 200000)):
                    r = g.ask(method, "/x", scheme=scheme, body=data, headers={"Cookie": "session=bad"}, c=c)
                    assert r.status == 401 and r.headers["X-Why"] == "no session" and r.body == (b"" if method == "HEAD" else body), (method, r.status, r.body[:50])
                assert len(a.seen) == seen
        portal.body = b"go"
        portal.mode = "302"
        r = g.ask()
        assert r.status == 302 and r.headers["Location"] == "https://login.test/?rd=there" and r.headers["Set-Cookie"] == "state=1" and r.body == b"go"
        f = Frames(g)
        f.ask(1, "/x")
        assert f.answer(1)[1] == b"go"
        f.ask(3, "/x", more=[("cookie", "session=good")])
        assert f.answer(3)[1] == b"a"
        portal.mode = "500"
        assert g.ask().status == 500
        # With a page to sign in at, a 401 turns into the way there.
        portal.mode = "401"
        g.conf["routes"][0]["rules"][0]["login"] = login | {"signin": "https://login.test/start"}
        g.reload()
        r = g.ask(path="/a b".replace(" ", "%20") + "?c=d&e=/")
        assert r.status == 302 and r.headers["Location"] == "https://login.test/start?rd=http%3A%2F%2Flocalhost%2Fa%2520b%3Fc%3Dd%26e%3D%2F", r.headers
        portal.mode = "403"
        assert g.ask().status == 403
        # A service that is not there lets nobody in.
        portal.mode = "401"
        while g.ask(headers=good).status == 200 and len(portal.seen) < 200:
            pass
        assert len(portal.seen) >= 200
        # First it takes connections and says nothing, which goes for those that were kept as well, and then not even that.
        portal.mode = "gone"
        for closed in (False, True):
            if closed:
                portal.shutdown()
                portal.server_close()
            seen, asked, start = len(a.seen), len(portal.seen), time.time()
            got = [g.ask(headers=good).status for _ in range(30)]
            assert set(got) <= {502, 503} and len(a.seen) == seen and len(portal.seen) == asked and time.time() - start < 5, got
    for change, why in (({"service": "nobody"}, "login.service: there is no service"), ({"path": "x"}, "login.path"), ({"headers": ["a b"]}, "login.headers"), ({"headers": ["Host"]}, "writes this header itself"), ({"signin": "login.test"}, "login.signin")):
        g = Gateway(services, [{"login": login | change, "backends": to("a")}], start=False)
        r = g.check()
        assert r.returncode and why in r.stderr, r.stderr


@test("gateway")
def not_too_often():
    a = Backend("a", keep=True)
    rules = [{"matches": [{"path": "/few"}], "rate": {"per_second": 5, "burst": 10}, "backends": to("a")}, {"matches": [{"path": "/minute"}], "rate": {"per_minute": 3}, "backends": to("a")}, {"backends": to("a")}]
    with Gateway({"a": [a]}, rules, log={"access": "json"}, clients={"proxies": ["127.0.0.1"]}) as g:
        def ask(path, client, c=None):
            return g.ask(path=path, c=c, headers={"X-Forwarded-For": client})
        # It counts over all connections, and so over all threads.
        got = [ask("/few", "203.0.113.1").status for _ in range(40)]
        assert 11 <= got.count(200) <= 14 and set(got) == {200, 429} and got[:11] == [200] * 11, got
        assert ask("/few", "203.0.113.2").status == 200 and ask("/", "203.0.113.1").status == 200
        time.sleep(1)
        got = [ask("/few", "203.0.113.1").status for _ in range(20)]
        assert 5 <= got.count(200) <= 8, got
        c = g.client()
        got = [ask("/minute", "203.0.113.1", c) for _ in range(6)]
        assert [r.status for r in got] == [200] * 4 + [429] * 2 and 15 <= int(got[-1].headers["Retry-After"]) <= 20, got[-1].headers
        # Whoever has one address of IPv6 has them all, up to the network.
        got = [ask("/minute", f"2001:db8::{n:x}", c).status for n in range(6)]
        assert got == [200] * 4 + [429] * 2 and ask("/minute", "2001:db8:0:1::1", c).status == 200, got
        # A reload gives nobody a new start.
        g.reload()
        assert ask("/minute", "203.0.113.1").status == 429
        soon(lambda: any(x["status"] == 429 and x["problem"] == "the client asks too often" for x in log_lines(g)))
        # Many clients take little memory.
        for n in range(30000):
            assert ask("/few", f"10.{n >> 16}.{n >> 8 & 255}.{n & 255}", c).status == 200
        rss = int(re.search(r"VmRSS:\s+(\d+)", pathlib.Path(f"/proc/{g.proc.pid}/status").read_text())[1])
        assert rss < 60000, rss
    for rate, why in (({}, "set this or per_minute"), ({"per_second": 1, "per_minute": 1}, "set this or per_minute"), ({"per_second": 0}, "from 1 to"), ({"per_second": 1, "burst": -1}, "burst")):
        r = Gateway({"a": [a]}, [{"rate": rate, "backends": to("a")}], start=False).check()
        assert r.returncode and why in r.stderr, r.stderr
