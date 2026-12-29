"""Runs the gateway under load for a long time: soak.py [minutes]. Every ten seconds the settings are read again, and
backends come and go. Fails if a request fails that a retry could have saved, or if memory keeps growing."""
import itertools
import http.client
import pathlib
import sys
import threading
import time

import e2e
from e2e import Backend, Gateway, endpoint, to


def main():
    minutes = float(sys.argv[1]) if len(sys.argv) > 1 else 60
    e2e.build("main")
    steady, shaky, new = Backend("a", keep=True), Backend("a", keep=True), Backend("a", keep=True)
    health = {"path": "/health", "interval_ms": 200, "timeout_ms": 500}
    services = {"x": {"endpoints": [endpoint(steady.port), endpoint(shaky.port)], "health": health}}
    rules = [{"backends": to("x"), "retry": {"attempts": 2}, "timeouts": {"request_ms": 10000}}]
    stop, bad, count = threading.Event(), [], itertools.count()

    # The shaky backend answers 503 and calls itself sick at times. Nothing it does may reach a client.
    answer = Backend.answer

    def moody(self, c, f, served):
        if self is shaky and self.sick:
            f.readline()
            while f.readline() not in (b"\r\n", b""):
                pass
            c.sendall(b"HTTP/1.1 503 No\r\nContent-Length: 0\r\n\r\n")
            return True
        return answer(self, c, f, served)
    Backend.answer = moody

    with Gateway(services, rules, log={"access": "json"}) as g:
        def load(scheme, path, want):
            c = g.client(scheme, 30)
            n = 0
            while not stop.is_set():
                try:
                    n += 1
                    if n % 50 == 0:
                        c.close()
                    r = g.ask(path=path, c=c)
                    if r.status != 200 or r.body != want:
                        bad.append((path, r.status, r.body[:50]))
                except (OSError, http.client.HTTPException) as e:
                    bad.append((path, repr(e)))
                    c = g.client(scheme, 30)
                next(count)
        jobs = [(s, p, w) for s in ("http", "https") for p, w in (("/", b"a"), ("/", b"a"), ("/big", e2e.BIG), ("/chunked", e2e.BIG))]
        threads = [threading.Thread(target=load, args=j, daemon=True) for j in jobs]
        for t in threads:
            t.start()

        def memory():
            return int(pathlib.Path(f"/proc/{g.proc.pid}/status").read_text().split("VmRSS:")[1].split()[0])
        start, early = time.time(), None
        for i in itertools.count():
            time.sleep(10)
            shaky.sick = "yes" if i % 3 == 1 else None
            ends = [endpoint(steady.port), endpoint(shaky.port)] + ([endpoint(new.port)] if i % 2 else [])
            g.reload(services={"x": {"endpoints": ends, "health": health}})
            for b in (steady, shaky, new):
                b.seen.clear()
            passed = time.time() - start
            if early is None and passed >= minutes * 10:
                early = memory()
            if i % 6 == 0:
                print(f"{passed:.0f}s: {next(count)} requests, {len(bad)} bad, {memory()} kB", flush=True)
                # The log is not what is being tested, and would fill the disk.
                g.out.truncate(0)
            if passed >= minutes * 60 or len(bad) > 20:
                break
        late = memory()
        stop.set()
        for t in threads:
            t.join(40)
        assert g.proc.poll() is None, "the gateway died"
        print(f"{next(count)} requests, {len(bad)} bad, memory {early} kB early and {late} kB at the end")
        assert not bad, bad[:5]
        assert late < early * 1.05 + 1000, "memory keeps growing"


if __name__ == "__main__":
    main()
