"""Trying again, and time limits."""
import http.client
import http.server
import socket
import ssl
import time

from harness import Backend, Gateway, on_both, test, to


def pair(retry=None, **limits):
    """A gateway in front of a and b."""
    a, b = Backend("a", keep=True), Backend("b", keep=True)
    rule = {"backends": to("x")} | ({"retry": retry} if retry else {}) | ({"timeouts": limits} if limits else {})
    return a, b, Gateway({"x": [a, b]}, [rule])


@test("gateway")
@on_both
def retries_a_503_on_the_other_endpoint(scheme):
    a, b, g = pair({"attempts": 1})
    with g:
        c = g.client(scheme)
        assert {g.ask(path="/fails-on-a", c=c).status for _ in range(30)} == {200}
        assert len(a.seen) > 3 and len(b.seen) == 30


@test("gateway")
def without_retries_a_503_is_passed_on():
    a, b, g = pair()
    with g:
        assert {g.ask(path="/fails-on-a").status for _ in range(30)} == {200, 503} and len(a.seen) + len(b.seen) == 30


@test("gateway")
def posts_are_not_retried():
    a, b, g = pair({"attempts": 3})
    with g:
        got = [g.ask(m, "/fails-on-a", body=body).status for m, body in (("POST", b"x"), ("POST", b""), ("GET", b"x")) for _ in range(20)]
        assert set(got) == {200, 503} and len(a.seen) + len(b.seen) == 60


@test("gateway")
def the_last_answer_is_passed_on():
    a, b, g = pair({"attempts": 2, "on": [503]})
    with g:
        r = g.ask(path="/fails")
        assert r.status == 503 and r.body in (b"a", b"b") and len(a.seen) + len(b.seen) == 3 and a.seen and b.seen
        # 502 is not on the list.
        assert g.ask(path="/nonsense").status == 502 and len(a.seen) + len(b.seen) == 4


@test("gateway")
def broken_answers_are_retried():
    a, b, g = pair({"attempts": 1})
    with g:
        assert g.ask(path="/nonsense").status == 502 and len(a.seen) == len(b.seen) == 1


@test("gateway")
def no_retry_after_the_answer_began():
    a, b, g = pair({"attempts": 3})
    with g:
        try:
            g.ask(path="/dies")
            raise AssertionError("a short answer looks whole")
        except http.client.IncompleteRead as e:
            assert e.partial == b"only this"
        assert len(a.seen) + len(b.seen) == 1


@test("gateway")
@on_both
def the_request_limit_is_504(scheme):
    a, b, g = pair({"attempts": 5}, request_ms=300)
    with g:
        c = g.client(scheme)
        start = time.time()
        assert g.ask(path="/slow", c=c).status == 504
        assert 0.25 < time.time() - start < 0.6
        assert g.ask(c=c).status == 200


@test("gateway")
@on_both
def the_limit_cuts_an_answer_that_has_begun(scheme):
    a, b, g = pair(request_ms=500)
    with g:
        start = time.time()
        try:
            g.ask(path="/dribble", scheme=scheme)
            raise AssertionError("it came whole")
        except (http.client.IncompleteRead, ssl.SSLError):
            pass
        assert 0.4 < time.time() - start < 0.9


@test("gateway")
def the_limit_covers_a_slow_upload():
    a, b, g = pair(request_ms=400)
    with g, socket.create_connection(("127.0.0.1", g.http), 5) as s:
        s.sendall(b"POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 10\r\n\r\n1")
        start = time.time()
        assert s.recv(100).startswith(b"HTTP/1.1 504") and 0.3 < time.time() - start < 0.8


@test("gateway")
def the_backend_limit_allows_a_retry():
    a, b, g = pair({"attempts": 1}, backend_ms=300, request_ms=3000)
    with g:
        for _ in range(8):
            assert g.ask(path="/slow-on-a").body == b"b"
        assert len(a.seen) > 0
