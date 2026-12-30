"""The gateway with one route, in front of backends that do as the path says."""
import concurrent.futures
import http.client
import http.server
import os
import pathlib
import random
import shlex
import shutil
import signal
import socket
import ssl
import subprocess
import time

from harness import BIG, Balancer, DATA, Skip, ask, bodies, client, context, lb, raw, test


def both(f):
    def run():
        for scheme in ("http", "https"):
            f(scheme)
    run.__name__ = f.__name__
    return run


@test("proxy")
@both
def get_and_forwarded_headers(scheme):
    r, body = ask(scheme, "GET", "/hello?a=1", headers={"X-Mine": "1", "X-Forwarded-For": "6.6.6.6"})
    assert (r.status, body) == (200, b"backend-a"), (r.status, body)
    method, target, headers, _ = lb().a.seen[-1]
    assert (method, target) == ("GET", "/hello?a=1")
    assert ("X-Mine", "1") in headers and ("X-Forwarded-Proto", scheme) in headers, headers
    assert [v for k, v in headers if k.lower() == "x-forwarded-for"] == ["127.0.0.1"], headers


@test("proxy")
@both
def head_has_no_body(scheme):
    c = client(scheme)
    r, body = ask(scheme, "HEAD", "/", c=c)
    assert (r.status, body, r.getheader("Content-Length")) == (200, b"", "9")
    assert ask(scheme, "GET", "/", c=c)[1] == b"backend-a"


@test("proxy")
@both
def big_downloads(scheme):
    c = client(scheme)
    for path in ("/big", "/chunked"):
        r, body = ask(scheme, "GET", path, c=c)
        assert r.status == 200 and body == BIG, (path, len(body))


@test("proxy")
@both
def big_uploads(scheme):
    c = client(scheme)
    r, body = ask(scheme, "POST", "/", BIG, c=c)
    assert r.status == 200 and body == BIG, len(body)
    r, body = ask(scheme, "POST", "/", iter([BIG[:1000], BIG[1000:]]), c=c, encode_chunked=True,
                  headers={"Transfer-Encoding": "chunked"})
    assert r.status == 200 and body == BIG, len(body)


@test("proxy")
@both
def keeps_the_connection(scheme):
    c = client(scheme)
    c.connect()
    port = c.sock.getsockname()[1]
    for path in ("/", "/empty", "/hints", "/until-close", "/cookies", "/nowhere-special"):
        r, _ = ask(scheme, "GET", path, c=c)
        assert c.sock and c.sock.getsockname()[1] == port, path
        if path == "/cookies":
            assert r.headers.get_all("Set-Cookie") == ["a=1", "b=2"]


@test("proxy")
def pipelined_requests():
    out = raw(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n" * 3 + b"POST / HTTP/1.1\r\nHost: localhost\r\n"
              b"Content-Length: 2\r\n\r\nhiGET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
    assert out.count(b"HTTP/1.1 200 OK") == 5 and out.count(b"backend-a") == 4 and b"\r\n\r\nhi" in out, out


@test("proxy")
def http10():
    out = raw(b"GET /chunked HTTP/1.0\r\nHost: localhost\r\n\r\n")
    head, body = out.split(b"\r\n\r\n", 1)
    assert b"chunked" not in head.lower() and b"Connection: close" in head and body == BIG, head


@test("proxy")
def expect_100_continue():
    with socket.create_connection(("127.0.0.1", lb().http), 10) as s:
        s.sendall(b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nExpect: 100-continue\r\n\r\n")
        assert s.recv(100) == b"HTTP/1.1 100 Continue\r\n\r\n"
        s.sendall(b"hi")
        assert s.recv(1000).endswith(b"\r\n\r\nhi")


@test("proxy")
def weights():
    got = [ask("http", "GET", "/", host="weights.test")[1] for _ in range(400)]
    a = got.count(b"backend-a")
    assert a + got.count(b"backend-b") == 400 and 255 <= a <= 345, a  # 300, give or take five sigma.


def fresh_connections(paths, method="GET", **kw):
    """Asks for each path in turn over one client connection. Returns the bodies, and how many
    connections the backend saw."""
    c, before = client("http"), lb().keeper.connections
    bodies = [ask("http", method, p, host="keep.test", c=c, **kw)[1] for p in paths]
    return bodies, lb().keeper.connections - before


@test("proxy")
def backend_connections_are_reused():
    ask("http", "GET", "/last", host="keep.test")
    bodies, new = fresh_connections(["/", "/chunked", "/empty", "/hints", "/cookies"] * 6)
    assert new <= 1 and bodies[0] == b"keeper" and bodies[1] == BIG and bodies[3] == b"ok", new
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        before = lb().keeper.connections
        list(pool.map(lambda _: fresh_connections(["/"] * 10), range(20)))
        assert lb().keeper.connections - before <= 20  # 200 requests: every thread has its own, so one for each client at most.


@test("proxy")
def a_used_connection_that_dies_is_replaced():
    bodies, new = fresh_connections(["/", "/once", "/", "/once"])
    assert bodies == [b"keeper"] * 4 and new >= 2, (bodies, new)


@test("proxy")
def posts_are_never_sent_twice():
    # The backend hangs up on every used connection that this comes in on. Nobody can tell whether it acted on
    # the request, so the client hears of it.
    before = len(lb().keeper.seen)
    bodies, _ = fresh_connections(["/", "/once"] * 5, "POST", body=b"pay")
    assert len(bodies) == 10 and set(bodies) == {b"pay", b"502 Bad Gateway\r\n"}, bodies
    assert len(lb().keeper.seen) - before == 10, len(lb().keeper.seen) - before


@test("proxy")
def posts_avoid_connections_that_were_closed():
    c = client("http")
    for _ in range(5):
        assert ask("http", "POST", "/quits", host="keep.test", c=c, body=b"pay")[1] == b"ok"
        time.sleep(0.02)


@test("proxy")
def dirty_connections_are_not_reused():
    bodies, new = fresh_connections(["/extra", "/", "/extra", "/", "/last", "/"])
    assert bodies == [b"ok", b"keeper"] * 2 + [b"ok", b"keeper"], bodies


@test("proxy")
def a_dead_backend_is_skipped():
    for _ in range(20):
        r, body = ask("http", "GET", "/", host="half-dead.test")
        assert (r.status, body) == (200, b"backend-b")


@test("proxy")
@both
def failure_statuses(scheme):
    for host, path, want in (("nowhere.test", "/", 404), ("a.test", "/other", 404), ("dead.test", "/", 502),
                             ("localhost", "/nonsense", 502), ("localhost", "/silent", 504)):
        r, _ = ask(scheme, "GET", path, host=host)
        assert r.status == want, (host, path, r.status)


@test("proxy")
def ambiguous_requests_are_refused():
    before = len(lb().a.seen)
    for h in (b"Content-Length: 5\r\nTransfer-Encoding: chunked", b"Content-Length: 5\r\nContent-Length: 6",
              b"Transfer-Encoding : chunked", b"X: a\r\n Transfer-Encoding: chunked"):
        out = raw(b"POST / HTTP/1.1\r\nHost: localhost\r\n" + h + b"\r\n\r\n0\r\n\r\nGET /smuggled HTTP/1.1\r\nHost: localhost\r\n\r\n")
        assert out.startswith(b"HTTP/1.1 400 ") and out.count(b"HTTP/1.1") == 1, out
    assert raw(b"POST / HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: gzip\r\n\r\n").startswith(b"HTTP/1.1 501 ")
    assert raw(b"GET / HTTP/1.1\r\nHost: localhost\r\nX: " + b"a" * 70000 + b"\r\n\r\n").startswith(b"HTTP/1.1 431 ")
    assert raw(b"POST / HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n").startswith(b"HTTP/1.1 400 ")
    assert len(lb().a.seen) == before, lb().a.seen[before:]


@test("proxy")
@both
def a_backend_that_dies_is_noticed(scheme):
    for path in ("/dies", "/dies-chunked"):
        try:
            _, body = ask(scheme, "GET", path)
            raise AssertionError(f"{path} looked complete: {body}")
        except (http.client.IncompleteRead, ssl.SSLError, ConnectionError):
            pass


@test("proxy")
def an_early_answer_gets_through():
    # The backend answers and never reads the body.
    out = raw(b"POST /early HTTP/1.1\r\nHost: localhost\r\nContent-Length: 50000000\r\n\r\n" + b"x" * 100000)
    assert out.startswith(b"HTTP/1.1 413 Too Big") and out.endswith(b"big"), out


@test("proxy")
def slow_clients_are_dropped():
    start = time.time()
    assert raw(b"") == b""  # Says nothing: closed without a word.
    assert raw(b"GET / HTTP/1.1\r\nHo").startswith(b"HTTP/1.1 408 ")
    with socket.create_connection(("127.0.0.1", lb().http), 10) as s:
        try:
            for _ in range(40):  # A byte now and then does not reset the clock.
                s.sendall(b"G")
                time.sleep(0.1)
            raise AssertionError("a trickle was served for 4 s")
        except OSError:
            pass
    with socket.create_connection(("127.0.0.1", lb().https), 10) as s:
        assert s.recv(100) == b""
    assert time.time() - start < 9


@test("proxy")
def a_flood_of_empty_records_is_dropped():
    # ChangeCipherSpec records are allowed during a handshake, and carry nothing.
    inc, out = ssl.MemoryBIO(), ssl.MemoryBIO()
    try:
        context().wrap_bio(inc, out, server_hostname="localhost").do_handshake()
    except ssl.SSLWantReadError:
        pass
    start = time.time()
    with socket.create_connection(("127.0.0.1", lb().https), 10) as s:
        s.sendall(out.read())
        try:
            while time.time() - start < 6:
                s.sendall(b"\x14\x03\x03\x00\x01\x01" * 50)
            raise AssertionError("still served after 6 s")
        except ConnectionError:
            pass


@test("proxy")
def idle_clients_hold_nobody_up():
    idle = [socket.create_connection(("127.0.0.1", lb().http), 10) for _ in range(400)]
    start = time.time()
    for _ in range(20):
        assert ask("http", "GET", "/")[0].status == 200
    took = time.time() - start
    assert took < 0.5, f"20 requests took {took:.1f} s beside 400 idle connections"
    for s in idle:
        s.close()


@test("proxy")
def a_backend_that_never_accepts_is_given_up():
    start = time.time()
    with concurrent.futures.ThreadPoolExecutor(20) as pool:
        got = list(pool.map(lambda _: ask("http", "GET", "/", host="stalled.test")[0].status, range(20)))
        assert ask("http", "GET", "/")[0].status == 200
    assert set(got) == {502} and time.time() - start < 2, (got, time.time() - start)


def stop(path, sig):
    """Starts a load balancer of its own, leaves a new and a used connection idle on it, asks for path if
    there is one, and sends the signal. Returns the answer, the exit status and the seconds it took."""
    b = Balancer(idle_ms=60000, head_ms=60000, progress_ms=60000)
    try:
        new = socket.create_connection(("127.0.0.1", b.http), 5)
        used = http.client.HTTPSConnection("localhost", b.https, context=context(), timeout=5)
        used.request("GET", "/")
        assert used.getresponse().read() == b"backend-a"
        answer = b""
        with socket.create_connection(("127.0.0.1", b.http), 20) as s:
            if path:
                s.sendall(b"GET %s HTTP/1.1\r\nHost: localhost\r\n\r\n" % path)
            time.sleep(0.5)
            start = time.time()
            b.proc.send_signal(sig)
            time.sleep(0.2)
            try:
                socket.create_connection(("127.0.0.1", b.http), 5).close()
                raise AssertionError("it still accepts connections")
            except ConnectionRefusedError:
                pass
            while path and (got := s.recv(65536)):
                answer += got
        status = b.proc.wait(20)
        took = time.time() - start
        new.close()
        used.close()
        return answer, status, took
    finally:
        b.proc.kill()


@test("proxy")
def stopping_finishes_a_request_in_progress():
    answer, status, took = stop(b"/slow", signal.SIGTERM)
    assert answer.startswith(b"HTTP/1.1 200 OK") and answer.endswith(b"backend-a"), answer
    assert b"Connection: close" in answer and status == 0 and took < 5, (answer, status, took)


@test("proxy")
def stopping_does_not_wait_for_idle_connections():
    for sig in (signal.SIGTERM, signal.SIGINT):
        _, status, took = stop(None, sig)
        assert status == 0 and took < 4, (status, took)


@test("proxy")
def stopping_takes_ten_seconds_at_most():
    answer, status, took = stop(b"/stuck", signal.SIGTERM)
    assert answer == b"" and status == 0 and 8 < took < 10, (answer, status, took)


@test("proxy")
def junk_on_the_https_port():
    # Not a first byte of TLS, after which it would be right to wait for more.
    for junk in (b"GET / HTTP/1.1\r\n\r\n", b"\x80" + os.urandom(299)):
        with socket.create_connection(("127.0.0.1", lb().https), 10) as s:
            s.sendall(junk)
            assert s.recv(100)[:3] == b"\x15\x03\x03"
    assert ask("https", "GET", "/")[0].status == 200


@test("proxy")
def curl_over_https():
    out = subprocess.run(["curl", "-sS", "-m", "10", "--cacert", str(DATA / "ca.pem"), "--resolve",
                          f"a.test:{lb().https}:127.0.0.1", f"https://a.test:{lb().https}/only/this"],
                         capture_output=True, text=True)
    assert out.stdout == "backend-b", out


@test("proxy")
def chromium_over_https():
    # Trusts exactly our leaf's key; every other check stays on. NODE is a node command that finds Playwright.
    node = shlex.split(os.environ.get("NODE", "node"))
    if not shutil.which(node[0]) or subprocess.run([*node, "-e", "require('playwright')"], capture_output=True).returncode:
        raise Skip("no Playwright: set NODE")
    pub = subprocess.run("openssl x509 -in default.pem -pubkey -noout | openssl pkey -pubin -outform der |"
                         " openssl dgst -sha256 -binary | base64", shell=True, cwd=DATA, capture_output=True, text=True)
    js = """
const { chromium } = require('playwright');
(async () => {
  const b = await chromium.launch({ args: ['--ignore-certificate-errors-spki-list=' + process.argv[1]] });
  const p = await b.newPage();
  const r = await p.goto(process.argv[2]);
  const d = await r.securityDetails();
  console.log(JSON.stringify([r.status(), await p.innerText('body'), d.protocol]));
  await b.close();
})().catch(e => { console.log(String(e)); process.exit(1); });
"""
    out = subprocess.run([*node, "-e", js, pub.stdout.strip(), f"https://localhost:{lb().https}/"],
                         capture_output=True, text=True, timeout=60)
    assert '[200,"backend-a","TLS 1.3"]' in out.stdout, out


@test("proxy")
def hostile_input_kills_nothing():
    # A slice or index out of range stops a whole Pleb process, so any client could do it.
    rnd = random.Random(7)
    good = [
        "POST /p\u00e4th?q=\U0001f600 HTTP/1.1\r\nHost: \u00fcber.test:80\r\nX-\u00e9: \u20ac\r\nCookie: \u20ac\r\nContent-Length: 3\r\n\r\nabc".encode(),
        "GET http://\u00fc:1/\u00e9 HTTP/1.1\r\nHost: [::1]:80\r\nConnection: \u00e9, ,\r\n\r\n".encode(),
        b"POST / HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n3;x\r\nabc\r\n0\r\nT: 1\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: \xff\xfe\r\n\r\n", b"GET / HTTP/1.1\r\nHost: .\r\n\r\n", b"GET / HTTP/1.1\r\nHost::\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: ]:\r\n\r\n", b"\r\n\r\n\r\n", b"GET http:// HTTP/1.1\r\nHost: a\r\n\r\n",
        b"GET /ws HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n\x81\x03abc",
        b"GET /ws HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c, websocket\r\n\r\nPRI * HTTP/2.0\r\n\r\n"]
    inc, out = ssl.MemoryBIO(), ssl.MemoryBIO()
    try:
        context(["http/1.1"]).wrap_bio(inc, out, server_hostname="localhost").do_handshake()
    except ssl.SSLWantReadError:
        pass
    hello = out.read()

    def poke(job):
        port, data = job
        try:
            with socket.create_connection(("127.0.0.1", port), 10) as s:
                s.sendall(data)
                s.shutdown(socket.SHUT_WR)
                while s.recv(65536):
                    pass
        except ConnectionError:
            pass

    def damage(data):
        b = bytearray(data)
        for _ in range(rnd.randint(1, 4)):
            at = rnd.randrange(len(b))
            how = rnd.randrange(3)
            if how == 0:
                b[at] = rnd.choice([0, 1, 13, 10, 32, 58, 127, 255, rnd.randrange(256)])
            elif how == 1:
                del b[at:at + rnd.randint(1, 9)]
            else:
                b[at:at] = b[at:at + rnd.randint(1, 9)]
            if not b:
                return b"x"
        return bytes(b)

    jobs = [(lb().http, g) for g in good]
    jobs += [(lb().http, damage(rnd.choice(good))) for _ in range(1500)]
    jobs += [(lb().https, damage(hello)) for _ in range(1500)]
    jobs += [(lb().https, hello[:n]) for n in range(0, len(hello), 3)]
    with concurrent.futures.ThreadPoolExecutor(12) as pool:
        list(pool.map(poke, jobs))
    for scheme in ("http", "https"):
        assert ask(scheme, "GET", "/")[0].status == 200


@test("proxy")
def memory_stays_put():
    def rss():
        text = pathlib.Path(f"/proc/{lb().proc.pid}/status").read_text()
        return int(text.split("VmRSS:")[1].split()[0])
    for _ in range(100):
        ask("https", "GET", "/")
    before = rss()
    for _ in range(400):
        ask("https", "GET", "/")
    assert rss() - before < 4000, f"grew from {before} to {rss()} kB over 400 connections"
