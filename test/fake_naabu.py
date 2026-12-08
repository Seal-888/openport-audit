"""Test double for naabu (see docs/SPEC.md section 9).

Replays test/fixtures/naabu/<ip>.<phase>.* instead of scanning.
"-tp 1000" is p0t (top ports), "-p <ranges>" is p1, "-pf <file>" is p2,
and "-pf" with "-rate" <= 50 is p2r (block retry; falls back to p2 fixtures).
With "-p" other than 1-65535, fixture lines for ports outside the range are dropped,
as real naabu would never report them. FAKE_NAABU_FIXTURES overrides the fixture folder.
"""
import http.server
import os
import re
import sys
import threading
import time

FIXTURES = os.environ.get("FAKE_NAABU_FIXTURES") or os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "fixtures", "naabu")
RANGES_RE = re.compile(r"^\d+(-\d+)?(,\d+(-\d+)?)*$")


def opt(args, name):
    for i, a in enumerate(args):
        if a == name and i + 1 < len(args):
            return args[i + 1]
    return None


def expand(spec):
    ports = []
    for part in spec.split(","):
        if "-" in part:
            a, b = part.split("-")
            ports.extend(range(int(a), int(b) + 1))
        else:
            ports.append(int(part))
    return ports


STATE = {"packets": 0, "total": 0}


def serve_metrics(port):
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            body = ('{"hosts":"1","packets":"%d","total":%d,"errors":"0"}'
                    % (STATE["packets"], STATE["total"])).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    srv = http.server.HTTPServer(("127.0.0.1", port), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()


def main():
    args = sys.argv[1:]
    if os.environ.get("FAKE_NAABU_FAIL_ALL") == "1":
        return 9
    host = opt(args, "-host")
    p = opt(args, "-p")
    pf = opt(args, "-pf")
    mp = opt(args, "-mp")
    tp = opt(args, "-tp")
    rate = int(opt(args, "-rate") or "0")

    requested = []
    if pf is not None:
        phase = "p2"
        if rate <= 50:
            phase = "p2r"
        with open(pf, encoding="utf-8") as f:
            content = f.read()
        if not content.endswith("\n") or not RANGES_RE.match(content.rstrip("\n")):
            return 7
        requested = expand(content.rstrip("\n"))
    elif tp == "1000" and p is None:
        phase = "p0t"
    elif p is not None and RANGES_RE.match(p):
        phase = "p1"
        if p != "1-65535":
            requested = expand(p)
    else:
        return 8

    STATE["total"] = {"p1": 65535 * 4, "p0t": 1000 * 4}.get(phase, len(requested) * 4)
    if mp:
        serve_metrics(int(mp))

    base = os.path.join(FIXTURES, "%s.%s" % (host, phase))
    if phase == "p2r" and not any(os.path.exists(base + e) for e in (".txt", ".exit", ".hang", ".stall", ".echo")):
        base = os.path.join(FIXTURES, "%s.p2" % host)
    if os.path.exists(base + ".hang"):
        for _ in range(600):
            STATE["packets"] += 50
            time.sleep(0.1)
        return 0
    if os.path.exists(base + ".stall"):
        STATE["packets"] = 100
        time.sleep(60)
        return 0
    if os.path.exists(base + ".exit"):
        with open(base + ".exit") as f:
            return int(f.read().strip())
    out = []
    if os.path.exists(base + ".txt"):
        with open(base + ".txt", encoding="utf-8", newline="") as f:
            text = f.read()
        if phase == "p1" and requested:
            keep = set(requested)
            lines = text.splitlines(True)
            text = "".join(l for l in lines
                           if not re.match(r"^[^:]+:\d+\s*$", l) or int(l.split(":")[1]) in keep)
        sys.stdout.write(text)
    elif os.path.exists(base + ".gen"):
        with open(base + ".gen") as f:
            out = expand(f.read().strip())
    elif os.path.exists(base + ".echo"):
        out = requested
    sys.stdout.write("".join("%s:%d\n" % (host, x) for x in out))
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
