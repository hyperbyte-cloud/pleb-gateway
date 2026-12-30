"""Endpoints that don't work, and how that is noticed."""
import socket
import time

from harness import Backend, Gateway, HEALTH, bodies, endpoint, free_port, soon, test, to


@test("gateway")
def a_sick_endpoint_gets_no_traffic_and_comes_back():
    a, b = Backend("a", keep=True), Backend("b", keep=True)
    ends = [endpoint(a.port), endpoint(b.port)]
    with Gateway({"x": {"endpoints": ends, "health": HEALTH}}, [{"backends": to("x")}]) as g:
        assert bodies(g) == {b"a", b"b"}
        a.sick = "yes"
        soon(lambda: bodies(g) == {b"b"})
        assert bodies(g, 100) == {b"b"}
        # A reload does not forget it.
        g.reload()
        assert bodies(g, 100) == {b"b"}
        a.sick = None
        soon(lambda: bodies(g) == {b"a", b"b"})


@test("gateway")
def all_sick_is_503():
    a = Backend("a")
    a.sick = "yes"
    with Gateway({"x": {"endpoints": [endpoint(a.port)], "health": HEALTH}}, [{"backends": to("x")}]) as g:
        assert g.ask().status == 200
        soon(lambda: g.ask().status == 503)
        g.reload(services={"x": {"endpoints": [endpoint(a.port)]}})
        assert g.ask().status == 200


@test("gateway")
def a_check_that_hangs_holds_up_no_other():
    a, b = Backend("a", keep=True), Backend("b", keep=True)
    a.sick, b.sick = "hang", "yes"
    services = {n: {"endpoints": [endpoint(s.port)], "health": HEALTH} for n, s in (("a", a), ("b", b))}
    with Gateway(services, [{"matches": [{"path": "/a"}], "backends": to("a")}, {"backends": to("b")}]) as g:
        soon(lambda: g.ask().status == 503, 1)
        soon(lambda: g.ask(path="/a").status == 503, 3)


@test("gateway")
def checks_without_a_path_only_connect():
    dead, a = free_port(), Backend("a", keep=True)
    health = {"interval_ms": 100}
    services = {"x": {"endpoints": [endpoint(dead), endpoint(a.port)], "health": health}, "y": {"endpoints": [endpoint(dead)], "health": health}}
    with Gateway(services, [{"matches": [{"path": "/y"}], "backends": to("y")}, {"backends": to("x")}]) as g:
        soon(lambda: g.ask(path="/y").status == 503)
        Backend("back", port=dead)
        soon(lambda: g.ask(path="/y").body == b"back")


@test("gateway")
def refusing_endpoints_are_left_alone():
    # Connecting to a listener with a full queue takes until the time limit, which tells the two cases apart.
    full, a = socket.create_server(("127.0.0.1", 0), backlog=0), Backend("a", keep=True)
    fill = [socket.socket() for _ in range(4)]
    for s in fill:
        s.setblocking(False)
        s.connect_ex(full.getsockname())
    time.sleep(0.2)
    port = full.getsockname()[1]
    services = {"x": {"endpoints": [endpoint(port, 1000), endpoint(a.port)]}, "alone": {"endpoints": [endpoint(port)]}}
    with Gateway(services, [{"matches": [{"path": "/alone"}], "backends": to("alone")}, {"backends": to("x")}], timeouts={"connect_ms": 200}) as g:
        c = g.client()
        times = []
        for _ in range(8):
            start = time.time()
            assert g.ask(c=c).body == b"a"
            times.append(time.time() - start)
        assert min(times[:3]) > 0.19 and max(times[3:]) < 0.1, times
        # With nobody else there it is tried anyway.
        start = time.time()
        assert [g.ask(path="/alone", c=c).status for _ in range(5)] == [502] * 5
        assert time.time() - start > 0.9
