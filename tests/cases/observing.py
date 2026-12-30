"""Metrics, readiness and the access log."""
import datetime
import http.client
import http.server
import os
import signal
import socket
import ssl
import threading
import time

from harness import Backend, Gateway, HEALTH, admin, endpoint, free_port, log_lines, numbers, soon, test, to


@test("gateway")
def metrics_count_what_happened():
    a, dead = Backend("a", keep=True), free_port()
    services = {"a": [a], "x": {"endpoints": [endpoint(a.port), endpoint(dead, 1000)]}, "sick": {"endpoints": [endpoint(dead)], "health": HEALTH}}
    routes = [{"name": "main", "hosts": ["localhost"], "rules": [{"matches": [{"path": "/x"}], "backends": to("x")},
                                                               {"backends": to("a"), "retry": {"attempts": 2, "on": [503]}}]},
              {"name": "to", "hosts": ["r.test"], "rules": [{"redirect": {"scheme": "https"}}]}]
    with Gateway(services, routes=routes, start=False) as g:
        get = admin(g)
        c, s = g.client(), g.client("https")
        for _ in range(7):
            assert g.ask(c=c).status == 200
        for _ in range(3):
            assert g.ask(c=s).status == 200
        assert g.ask(path="/fails", c=c).status == 503 and g.ask(host="r.test", c=c).status == 302
        assert g.ask(host="none.test", c=c).status == 404 and g.ask(path="/x", c=c).status == 200
        assert raw_to(g.http, b"nonsense\r\n\r\n").startswith(b"HTTP/1.1 400")
        assert raw_to(g.https, b"GET / HTTP/1.1\r\n\r\n")[:1] == b"\x15"
        soon(lambda: numbers(get()[1])[f'pleb_gateway_endpoint_up{{service="sick",endpoint="127.0.0.1:{dead}"}}'] == 0)
        # Counts may take a fifth of a second to show up.
        soon(lambda: numbers(get()[1])['pleb_gateway_request_duration_seconds_count{route="main"}'] == 12)
        n = numbers(get()[1])

        def requests(listener, route, status):
            return n.get(f'pleb_gateway_requests_total{{listener="{listener}",route="{route}",status="{status}"}}', 0)
        assert (requests("web", "main", 200), requests("secure", "main", 200), requests("web", "main", 503)) == (8, 3, 1), n
        assert (requests("web", "to", 302), requests("web", "", 404), requests("web", "", 400)) == (1, 1, 1), n
        assert n['pleb_gateway_request_duration_seconds_count{route="main"}'] == 12
        assert 0 < n['pleb_gateway_request_duration_seconds_sum{route="main"}'] < 5

        def end(what, service, port):
            return n[f'pleb_gateway_{what}{{service="{service}",endpoint="127.0.0.1:{port}"}}']
        assert (end("attempts_total", "a", a.port), end("retries_total", "a", a.port), end("attempt_failures_total", "a", a.port)) == (13, 2, 0)
        assert end("attempts_total", "x", a.port) == 1 and end("attempts_total", "x", dead) == end("attempt_failures_total", "x", dead)
        assert end("endpoint_up", "a", a.port) == 1
        assert n["pleb_gateway_connections"] == 2 and n["pleb_gateway_reload_success"] == 1 and time.time() - n["pleb_gateway_reload_timestamp_seconds"] < 60
        assert n['pleb_gateway_tls_handshakes_total{result="ok"}'] == 1 and n['pleb_gateway_tls_handshakes_total{result="failed"}'] == 1
        c.close()
        s.close()
        soon(lambda: numbers(get()[1])["pleb_gateway_connections"] == 0)


def raw_to(port, data):
    with socket.create_connection(("127.0.0.1", port), 5) as s:
        s.sendall(data)
        out = b""
        while (got := s.recv(65536)):
            out += got
        return out


@test("gateway")
def metrics_never_go_down_on_reload():
    a, b = Backend("a"), Backend("b")
    with Gateway({"a": [a], "b": [b]}, [{"backends": to("a")}], start=False) as g:
        get = admin(g)
        for _ in range(5):
            g.ask()
        time.sleep(0.3)
        before = numbers(get()[1])
        g.conf["services"] = {"b": g.conf["services"]["b"]}
        g.conf["listeners"].reverse()
        g.reload(routes=[{"name": "first", "hosts": ["new.test"], "rules": [{"backends": to("b")}]}, {"name": "all", "rules": [{"backends": to("b")}]}])
        g.ask()
        time.sleep(0.3)
        after = numbers(get()[1])
        for k, v in before.items():
            if "_up" not in k:
                assert after[k] >= v, (k, v, after[k])
        assert after['pleb_gateway_requests_total{listener="web",route="all",status="200"}'] == 6
        assert f'pleb_gateway_endpoint_up{{service="a",endpoint="127.0.0.1:{a.port}"}}' not in after
        g.path.write_text("{")
        g.reload_as_is("reload refused")
        assert numbers(get()[1])["pleb_gateway_reload_success"] == 0


@test("gateway")
def labels_ignore_clients():
    a = Backend("a")
    with Gateway({"a": [a]}, routes=[{"name": "a", "hosts": ["a.test"], "rules": [{"backends": to("a")}]}], start=False) as g:
        get = admin(g)
        c = g.client()
        assert g.ask(host="x", c=c).status == 404
        soon(lambda: 'status="404"} 1' in get()[1])
        lines = len(get()[1].splitlines())
        for i in range(1000):
            assert g.ask("M%d" % i, f"/{i}", host=f"h{i}.test", c=c).status == 404
        soon(lambda: 'status="404"} 1001' in get()[1])
        assert len(get()[1].splitlines()) == lines


@test("gateway")
def ready_until_stopping():
    a = Backend("a")
    with Gateway({"a": [a]}, [{"backends": to("a")}], start=False) as g:
        get = admin(g)
        assert [get(p)[0] for p in ("/readyz", "/healthz", "/", "/metrics?x")] == [200, 200, 404, 404]
        c = g.client()
        c.request("GET", "/slow", headers={"Host": "h"})
        time.sleep(0.2)
        g.proc.send_signal(signal.SIGTERM)
        time.sleep(0.2)
        assert [get(p)[0] for p in ("/readyz", "/healthz")] == [503, 200]
        assert c.getresponse().read() == b"a" and g.proc.wait(5) == 0


@test("gateway")
def logs_each_request():
    a = Backend("a")
    with Gateway({"a": [a]}, [{"matches": [{"path": "/a"}], "backends": to("a")}], start=False) as g:
        g.conf["routes"][0]["name"] = 'say "all"'
        g.start_again()
        c = g.client()
        assert g.ask("POST", "/a/b?secret=1", host="H:80", body=b"12345", c=c).status == 200
        assert g.ask(path="/caf%C3%A9", c=c).status == 404
        raw_to(g.http, b"what\r\n\r\n")
        try:
            g.ask(path="/a/dies", scheme="https")
        except (http.client.IncompleteRead, ssl.SSLError):
            pass
        soon(lambda: len(log_lines(g)) == 4)
        # Each thread hands over its own lines, so they are not in order.
        one, two, three, four = (next(e for e in log_lines(g) if e["path"] == p) for p in ("/a/b", "/caf%C3%A9", "", "/a/dies"))
        assert "secret" not in g.said("out")
        assert (one["client"], one["listener"], one["route"], one["method"], one["host"], one["path"], one["status"]) == (
            "127.0.0.1", "web", 'say "all"', "POST", "H:80", "/a/b", 200), one
        assert one["received"] > 5 and one["sent"] > 5 and 0 < one["duration_ms"] < 5000 and one["attempts"] == 1 and one["problem"] == ""
        assert one["endpoint"] == f"127.0.0.1:{a.port}"
        when = datetime.datetime.fromisoformat(one["time"].replace("Z", "+00:00")).timestamp()
        assert abs(time.time() - when) < 10, one["time"]
        assert (two["status"], two["path"], two["route"], two["endpoint"], two["problem"]) == (404, "/caf%C3%A9", "", "", "no rule is for this")
        assert three["status"] == 400 and three["problem"] == "the request is malformed"
        assert four["listener"] == "secure" and four["status"] == 200
        g.reload(log={"access": "off"})
        assert g.ask(path="/a").status == 200
        time.sleep(0.3)
        assert len(log_lines(g)) == 4


@test("gateway")
def problems_are_logged():
    a, dead = Backend("a"), free_port()
    services = {"a": [a], "dead": {"endpoints": [endpoint(dead)]}, "none": []}
    rules = [{"matches": [{"path": f"/{n}"}], "backends": to(n)} for n in ("dead", "none")] + [{"backends": to("a"), "timeouts": {"request_ms": 300}}]
    with Gateway(services, rules) as g:
        for path in ("/dead", "/none", "/slow", "/nonsense", "/dies"):
            try:
                g.ask(path=path)
            except http.client.IncompleteRead:
                pass
        c = g.client()
        c.request("POST", "/", headers={"Host": "h", "Content-Length": "10"})
        c.sock.sendall(b"12")
        time.sleep(0.1)
        c.close()
        soon(lambda: len(log_lines(g)) == 6)
        assert sorted((e["status"], e["problem"]) for e in log_lines(g)) == sorted([
            (502, "no endpoint takes connections"), (503, "no endpoint is up"), (504, "the backend did not answer in time"),
            (502, "the backend sent no proper answer"), (200, "the answer was cut off"), (499, "the client went away")]), log_lines(g)


@test("gateway")
def the_log_is_complete_after_stopping():
    a = Backend("a", keep=True)
    with Gateway({"a": [a]}, [{"backends": to("a")}]) as g:
        def many(n):
            c = g.client()
            for _ in range(n):
                g.ask(c=c)
        threads = [threading.Thread(target=many, args=(500,)) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        g.proc.send_signal(signal.SIGTERM)
        assert g.proc.wait(12) == 0 and len(log_lines(g)) == 4000


@test("gateway")
def a_blocked_log_does_not_hold_up_traffic():
    a = Backend("a", keep=True)
    with Gateway({"a": [a]}, [{"backends": to("a")}], start=False) as g:
        reader, g.stdout = os.pipe()
        get = admin(g)
        os.close(g.stdout)
        path = "/" + "x" * 30000

        def many():
            c = g.client()
            for _ in range(150):
                assert g.ask(path=path, c=c).status == 200
        threads = [threading.Thread(target=many) for _ in range(8)]
        start = time.time()
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert time.time() - start < 20
        lost = numbers(get()[1])["pleb_gateway_log_lines_lost_total"]
        assert lost > 0, lost
        # And when nobody is there at all any more.
        os.close(reader)
        assert g.ask().status == 200
        time.sleep(0.3)
        assert g.ask().status == 200
        g.proc.send_signal(signal.SIGTERM)
        assert g.proc.wait(5) == 0
