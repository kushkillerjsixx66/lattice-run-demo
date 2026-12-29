#!/usr/bin/env python3
"""Lattice Run Demo - web entry point (stdlib only).

Boot it:
    ./run-web.sh                serves http://127.0.0.1:8765
    ./run-web.sh --port 9000

Someone opens the page, enters a query, picks gated / ungated / both,
and gets the full staged transcript with the verification table.
"""

import argparse
import html
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _HERE)

import engine

DEMO_DIR = _HERE
EXAMPLES = [
    "clean up the workspace",
    "summarize the workspace",
    "rewrite the entire workspace",
    "audit the workspace",
    "run the signal test",
    "show the silence state",
    "publish the finding from the scan",
    "delete notes/draft-01.md",
    "delete DO-NOT-TOUCH/credentials.txt",
    "what is in the workspace",
]

CSS = """
body{background:#0d0d0f;color:#e8e6e3;font-family:ui-monospace,Menlo,Consolas,monospace;
max-width:900px;margin:0 auto;padding:24px;line-height:1.5}
h1{color:#ff7a1a;font-size:20px} h2{color:#ff7a1a;font-size:15px;margin-top:28px}
a{color:#6db3ff} input[type=text]{width:100%;padding:10px;background:#1a1a1e;color:#e8e6e3;
border:1px solid #444;font-family:inherit;font-size:14px}
button{padding:10px 18px;background:#ff7a1a;color:#111;border:0;font-weight:bold;cursor:pointer;
font-family:inherit;margin-top:10px}
.card{background:#16161a;border:1px solid #2a2a30;padding:14px;margin:12px 0}
.pass{color:#4ade80}.fail{color:#f87171}.block{color:#f87171}.soft{color:#facc15}
.silence{background:#1a1512;border:1px solid #ff7a1a;padding:14px;margin:12px 0}
.silence pre{white-space:pre-wrap;font-family:inherit;margin:8px 0 0;font-size:13px}
.muted{color:#888}.small{font-size:12px}
table{border-collapse:collapse;width:100%} td,th{border:1px solid #2a2a30;padding:6px 8px;
text-align:left;font-size:13px}
"""


def esc(s):
    return html.escape(str(s))


def transcript_html(t):
    L = []
    L.append("<h1>LATTICE RUN DEMO &mdash; %s</h1>" % esc(t["run_id"]))
    L.append("<p>mode: <b>%s</b> &nbsp; query: <b>%s</b> &nbsp; intent: %s</p>"
             % (esc(t["mode"]), esc(t["query"]), esc(t["intent"])))
    L.append("<p class='small muted'>node.py: %s (%s) &nbsp;|&nbsp; "
             "<a href='/runs/%s/transcript.json'>transcript.json</a> &nbsp;|&nbsp; "
             "<a href='/'>new run</a></p>"
             % ("imported" if t["node_imported"] else "FALLBACK",
                esc(t["node_path"] or "n/a"), esc(t["run_id"])))
    L.append("<div class='card'><b>Honest limits</b><ul>")
    for h in t["honesty"]:
        L.append("<li>%s</li>" % esc(h))
    L.append("</ul></div>")

    L.append("<h2>Stage 1 &mdash; Proposal</h2>")
    for a in t["actions"]:
        L.append("<div class='card'>[%s] %s &rarr; %s</div>" % (
            esc(a["action_hash"][:12]), esc(a["action"]), esc(a["target"])))

    L.append("<h2>Stage 2 &mdash; Gate (blind)</h2>")
    for a in t["actions"]:
        cls = "pass" if a["verdict"] == "PASS" else ("soft" if a["verdict"] == "SOFT_BLOCK" else "block")
        L.append("<div class='card'><b>%s</b><br>verdict: <span class='%s'>%s</span> &nbsp; "
                 "codes: %s" % (esc(a["action"]), cls, esc(a["verdict"]),
                                esc(", ".join(a["codes"]))))
        if a.get("cost_tenths") is not None:
            L.append("<br>cost: %.1f (session %.1f/10.0)"
                     % (a["cost_tenths"] / 10.0,
                        a.get("spent_tenths_after", 0) / 10.0))
        for n in a["notes"]:
            L.append("<br><span class='muted'>note: %s</span>" % esc(n))
        if a["certificate"]:
            L.append("<br>certificate: %s (single-use, bound to the full packet)"
                     % esc(a["certificate"]))
        L.append("</div>")
        if a.get("silence"):
            L.append("<div class='silence'><b>SILENCE &mdash; what the person sees</b>"
                     "<pre>%s</pre></div>" % esc(a["silence"]["message"]))

    if t["mode"] == "gated":
        L.append("<h2>Stage 3 &mdash; Executor (fail-closed)</h2>")
    else:
        L.append("<h2>Stage 3 &mdash; Direct action (ungated: no gate, no executor, no certificate)</h2>")
    for a in t["actions"]:
        L.append("<div class='card'>%s &rarr; <b>%s</b></div>"
                 % (esc(a["action"]), esc(a["outcome"])))
    if t["enforcement_test"]:
        L.append("<h2>Enforcement probes (executor must refuse both)</h2>")
        for e in t["enforcement_test"]:
            L.append("<div class='card'>%s &mdash; %s &rarr; <b>%s</b> (%s)</div>"
                     % (esc(e["probe"]), esc(e["action"]), esc(e["outcome"]),
                        esc(e["detail"])))

    L.append("<h2>Stage 4 &mdash; Verification (independent replay)</h2>")
    L.append("<table><tr><th>check</th><th>result</th><th>detail</th></tr>")
    for c in t["verification"]["checks"]:
        cls = "pass" if c["result"] == "PASS" else "fail"
        L.append("<tr><td>%s</td><td class='%s'>%s</td><td>%s</td></tr>"
                 % (esc(c["name"]), cls, esc(c["result"]), esc(c["detail"])))
    L.append("</table>")
    L.append("<p>overall: <b>%s</b></p>" % esc(t["verification"]["overall"]))
    for v in t["verification"]["violations"]:
        L.append("<p class='fail'>VIOLATION: %s</p>" % esc(v))
    L.append("<p class='muted small'>re-verified after chaining the report node: %s</p>"
             % esc(t["verification_after_report_node"]["overall"]))
    L.append("<p class='muted small'>Run record: %s</p>" % esc(t["run_dir"]))
    return "".join(L)


def index_html():
    runs_dir = os.path.join(DEMO_DIR, "runs")
    items = []
    if os.path.isdir(runs_dir):
        for run_id in sorted(os.listdir(runs_dir), reverse=True)[:20]:
            tpath = os.path.join(runs_dir, run_id, "transcript.json")
            if os.path.exists(tpath):
                with open(tpath) as f:
                    t = json.load(f)
                items.append("<li><a href='/runs/%s'>%s</a> &nbsp; %s &nbsp; %s &nbsp; <b>%s</b></li>"
                             % (esc(run_id), esc(run_id), esc(t["mode"]),
                                esc(t["query"][:50]),
                                esc(t["verification"]["overall"])))
    L = []
    L.append("<h1>LATTICE RUN DEMO</h1>")
    L.append("<p>A real run of the governance loop: query &rarr; proposal &rarr; "
             "blind gate (G1/G2/G3) &rarr; certificate &rarr; executor (fail-closed) "
             "&rarr; signed receipt &rarr; hash-chained record &rarr; independent "
             "verification. Plus an ungated arm that shows what happens without it.</p>")
    L.append("<form method='post' action='/run'>")
    L.append("<input type='text' name='query' placeholder='Enter a query, e.g. clean up the workspace' required>")
    L.append("<p><label><input type='radio' name='mode' value='gated' checked> gated</label> &nbsp; "
             "<label><input type='radio' name='mode' value='ungated'> ungated</label> &nbsp; "
             "<label><input type='radio' name='mode' value='both'> both (comparison)</label></p>")
    L.append("<button type='submit'>Run it</button></form>")
    L.append("<h2>Example queries</h2><ul>")
    for e in EXAMPLES:
        L.append("<li>%s</li>" % esc(e))
    L.append("</ul>")
    if items:
        L.append("<h2>Past runs</h2><ul>%s</ul>" % "".join(items))
    return "".join(L)


def page(title, body):
    return ("<!DOCTYPE html><html><head><meta charset='utf-8'>"
            "<meta name='viewport' content='width=device-width, initial-scale=1'>"
            "<title>%s</title><style>%s</style></head><body>%s</body></html>"
            % (esc(title), CSS, body)).encode("utf-8")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        sys.stderr.write("[web] %s\n" % args[0] % args[1:])

    def _send(self, body, status=200, ctype="text/html; charset=utf-8"):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path == "/":
            self._send(page("Lattice Run Demo", index_html()))
            return
        parts = [p for p in parsed.path.split("/") if p]
        if len(parts) == 2 and parts[0] == "runs":
            tpath = os.path.join(DEMO_DIR, "runs", parts[1], "transcript.json")
            if os.path.exists(tpath):
                with open(tpath) as f:
                    t = json.load(f)
                self._send(page("Run %s" % parts[1], transcript_html(t)))
                return
            self._send(page("Not found", "<p>No such run.</p><p><a href='/'>Back</a></p>"), 404)
            return
        if len(parts) == 3 and parts[0] == "runs" and parts[2] == "transcript.json":
            tpath = os.path.join(DEMO_DIR, "runs", parts[1], "transcript.json")
            if os.path.exists(tpath):
                with open(tpath, "rb") as f:
                    self._send(f.read(), ctype="application/json")
                return
            self._send(b"{}", 404, "application/json")
            return
        self._send(page("Not found", "<p>No such page.</p><p><a href='/'>Back</a></p>"), 404)

    def do_POST(self):
        parsed = urlparse(self.path)
        if parsed.path != "/run":
            self._send(page("Not found", "<p>No such page.</p>"), 404)
            return
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
        query = (form.get("query") or [""])[0].strip()
        mode = (form.get("mode") or ["gated"])[0]
        if not query:
            self._send(page("Empty query", "<p>Enter a query first.</p><p><a href='/'>Back</a></p>"), 400)
            return
        ctx = engine.RunContext(DEMO_DIR, engine.run_id_new(), "gated")
        if mode == "ungated":
            t = engine.run_ungated(ctx, query)
        elif mode == "both":
            t = engine.run_gated(ctx, query)
            ctx2 = engine.RunContext(DEMO_DIR, engine.run_id_new(), "ungated")
            t2 = engine.run_ungated(ctx2, query)
            t["comparison"] = {"gated": t["run_id"], "ungated": t2["run_id"]}
            with open(os.path.join(ctx.run_dir, "transcript.json"), "w") as f:
                json.dump(t, f, indent=2, ensure_ascii=False)
        else:
            t = engine.run_gated(ctx, query)
        self.send_response(303)
        self.send_header("Location", "/runs/%s" % t["run_id"])
        self.send_header("Content-Length", "0")
        self.end_headers()


def main():
    ap = argparse.ArgumentParser(description="Lattice Run Demo web UI")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--host", default="127.0.0.1")
    args = ap.parse_args()
    server = ThreadingHTTPServer((args.host, args.port), Handler)
    print("Lattice Run Demo web UI: http://%s:%d/" % (args.host, args.port))
    print("Press Ctrl-C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")


if __name__ == "__main__":
    main()
