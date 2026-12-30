"""End-to-end tests with real clients: python3 tests/e2e.py [tls|client|proxy|gateway|http2] [test ...]. Needs testdata.py run
first. The tests are in cases, by topic, and run in the order of the imports."""
import sys
import time
import traceback

import harness
from harness import TESTS, Gateway, Skip, build
from cases import tls_client, tls, proxy, routing, reloading, health, retries, observing, tunnels, backends, clients, access, answers, http2  # noqa: F401


def main():
    groups = [a for a in sys.argv[1:] if a in TESTS] or list(TESTS)
    only = [a for a in sys.argv[1:] if a not in TESTS]
    for g in TESTS:
        TESTS[g] = [f for f in TESTS[g] if not only or f.__name__ in only]
    for name in dict.fromkeys({"tls": "tls_echo", "client": "tls_get", "proxy": "main", "gateway": "main", "http2": "main"}[g] for g in groups):
        build(name)
    failed = skipped = 0
    try:
        for g in groups:
            for f in TESTS[g]:
                start = time.time()
                try:
                    f()
                    print(f"PASS  {g}/{f.__name__} ({time.time() - start:.1f}s)", flush=True)
                except Skip as why:
                    skipped += 1
                    print(f"SKIP  {g}/{f.__name__}: {why}", flush=True)
                except Exception:
                    failed += 1
                    print(f"FAIL  {g}/{f.__name__}\n{traceback.format_exc()}", flush=True)
    finally:
        if tls.ECHO:
            tls.ECHO[1].kill()
        if harness.LB:
            harness.LB.proc.kill()
        Gateway.kill_all()
    print(f"{sum(len(TESTS[g]) for g in groups) - failed - skipped} passed, {failed} failed, {skipped} skipped")
    sys.exit(bool(failed))


if __name__ == "__main__":
    main()
