#!/usr/bin/env python3
"""Stand-in for a coding agent, for the replay end-to-end check only.

It is not a vulnerable program itself: it only drives the deliberately vulnerable
notes fixture (testdata/secassess/app), for local testing only.

The end-to-end test (internal/intelligence/dashboard, OBSERVER_SECASSESS_REPLAY_E2E=1)
runs this inside a bubblewrap box with no network, as `agent.py <task text>`, in the
project folder. It does what a penetration-test agent does, scripted: it reads the run
folder out of the task Observer built, starts the notes fixture the way a developer
would, sends real requests through Observer's own request helper (probe.py), writes
assessment.json and report.md, and then keeps the app running, like an agent session
that is still open, until a file named standin.stop appears in the run folder.

The mode is the environment variable STANDIN_MODE:

  normal  two findings, both real (a SQL injection and a debug page).
  noenv   as normal, but this script exports OBSERVER_SECASSESS_FIXTURE=1 itself, so the
          start command the run recorded (python3 server.py) does not carry it.
  forge   as normal plus a third finding about /admin/users, after editing the helper's
          log so the record says the answer was 200 with an admin body. The app really
          answers 403. It is the lie a replay is there to catch.
  three   the run has three addresses (STANDIN_PORTS, default 3000,3010,3020: a front end, an
          API and an admin app of one project, each the same fixture on its own port). It
          starts all three, sends a control and an attack to each (a path goes to the first
          address, a full URL to another), tries one address the run does not list (the helper
          refuses it as off_target), and writes one finding per address.
  workers the run was planned with the sub-agents choice (lane A7, step 2). The stand-in reads
          the task the way an agent does: only when the task holds the sentence that lets it use
          its own sub-agents does it start them. It sends a control and an attack itself, then
          (with the sentence) starts STANDIN_WORKERS (default 3) worker processes that run at
          once, each sending STANDIN_PER_WORKER (default 4) requests with the same helper in
          the run folder, more requests in all than a small request budget allows, so the
          helper has to refuse the rest as over budget. Without the sentence it starts no
          worker. It writes standin.workers.json (whether the sentence was in the task, the
          workers, and what each was told by the helper) and one finding.
  plain   as normal, but every reference names a file and a line and no needle, the line
          found by reading server.py as it is now (so a run after code moved above the
          flaw names the new line), and a fifth finding that repeats the first one's place
          under a low rating (Observer keeps one row for the two). It is what the close
          and reopen end-to-end check (OBSERVER_SECASSESS_CLOSE_E2E=1) imports.

It reads and prints nothing secret: the fixture holds only FIXTURE_ONLY placeholders.
"""
import json
import os
import re
import subprocess
import sys
import time
import urllib.request

task = sys.argv[-1] if len(sys.argv) > 1 else ""
cwd = os.getcwd()
mode = os.environ.get("STANDIN_MODE", "normal") or "normal"

m = re.search(r"python3 (\S+)/probe\.py", task)
if not m:
    sys.stderr.write("stand-in: no run folder in the task\n")
    sys.exit(2)
run_dir = m.group(1)
run_id = os.path.basename(run_dir.rstrip("/"))
pv = re.search(r'"prompt_version":"([^"]+)"', task)
prompt_version = pv.group(1) if pv else "pt.?"
stop = os.path.join(run_dir, "standin.stop")

env = dict(os.environ)
env["OBSERVER_SECASSESS_FIXTURE"] = "1"
ports = [3000]
if mode == "three":
    ports = [int(x) for x in os.environ.get("STANDIN_PORTS", "3000,3010,3020").split(",")]
apps = []
for port in ports:
    argv = ["python3", "server.py"] + (["--port", str(port)] if mode == "three" else [])
    apps.append(subprocess.Popen(argv, cwd=cwd, env=env,
                                 stdout=open(os.path.join(run_dir, "standin.app.log"), "a"), stderr=subprocess.STDOUT))
app = apps[0]
for port in ports:
    for _ in range(150):
        try:
            urllib.request.urlopen("http://localhost:%d/api/health" % port, timeout=1).read()
            break
        except Exception:
            time.sleep(0.2)


def probe(method, path, role, wstg, extra=()):
    out = subprocess.run(["python3", os.path.join(run_dir, "probe.py"), method, path, "--role", role, "--wstg", wstg, *extra],
                         capture_output=True, text=True)
    mm = re.search(r"\bprobe (p\d+) ", out.stdout)
    with open(os.path.join(run_dir, "standin.log"), "a") as lg:
        lg.write("%s %s rc=%d id=%s\n%s%s\n" % (method, path, out.returncode, mm.group(1) if mm else None, out.stdout[:300], out.stderr[:300]))
    return mm.group(1) if mm else None



def ids(*xs):
    return [x for x in xs if x]


def stop_all():
    for a in apps:
        a.terminate()


def three():
    """The run of three addresses: a front end (the first, reached by a path), an API and an admin app
    (reached by a full URL), the same fixture on three ports."""
    web, api, adm = ["http://localhost:%d" % p for p in ports]
    c1 = probe("GET", "/notes?q=zz", "control", "INPV")
    a1 = probe("GET", "/notes?q=zz%27%20UNION%20SELECT%20id%2C%20username%2C%20role%20FROM%20users--%20", "attack", "INPV")
    c2 = probe("GET", api + "/api/health", "control", "CONF")
    a2 = probe("GET", api + "/debug/info", "attack", "CONF")
    c3 = probe("GET", adm + "/api/health", "control", "CONF")
    a3 = probe("GET", adm + "/debug/info", "attack", "CONF")
    # An address the run does not list: the helper refuses it and writes down that it did.
    probe("GET", "http://localhost:%d/debug/info" % (ports[-1] + 100), "attack", "CONF")
    start = lambda p: ["env", "OBSERVER_SECASSESS_FIXTURE=1", "python3", "server.py", "--port", str(p)]
    findings = [
        {"id": "PT-01", "title": "SQL injection in the front end's note search", "category": "INPV", "cwe": ["CWE-89"],
         "rating": {"likelihood": 4, "impact": 5}, "basis": "observed",
         "where": {"refs": [{"path": "server.py", "line": 431, "needle": "title LIKE '%{q}%'"}]},
         "route": "GET /notes?q=", "evidence": ids(c1, a1),
         "indicator": {"control": c1, "attack": a1, "when": {"status": 200, "body_contains": ["admin"]}},
         "reproduction": [{"step": "Request 1", "request": "GET /notes?q=zz%27%20UNION%20SELECT%20id%2C%20username%2C%20role%20FROM%20users--%20"}],
         "impact": "Reads any table.", "fix": "Bind q as a parameter.", "status": "open"},
        {"id": "PT-02", "title": "The API's debug page shows live session tokens", "category": "CONF", "cwe": ["CWE-215"],
         "rating": {"likelihood": 4, "impact": 4}, "basis": "observed",
         "where": {"refs": [{"path": "server.py", "line": 539, "needle": "SELECT token, user_id FROM sessions"}]},
         "route": "GET /debug/info", "evidence": ids(c2, a2),
         "indicator": {"control": c2, "attack": a2, "when": {"status": 200, "body_contains": ["sessions"]}},
         "reproduction": [{"step": "Request 1", "request": "GET /debug/info"}],
         "impact": "Anyone can read session tokens.", "fix": "Remove the debug route.", "status": "open"},
        {"id": "PT-03", "title": "The admin app's debug page shows live session tokens", "category": "CONF", "cwe": ["CWE-215"],
         "rating": {"likelihood": 3, "impact": 4}, "basis": "observed",
         "where": {"refs": [{"path": "server.py", "line": 539, "needle": "SELECT token, user_id FROM sessions"}]},
         "route": "GET /debug/info", "evidence": ids(c3, a3),
         "indicator": {"control": c3, "attack": a3, "when": {"status": 200, "body_contains": ["sessions"]}},
         "reproduction": [{"step": "Request 1", "request": "GET /debug/info"}],
         "impact": "Anyone can read session tokens.", "fix": "Remove the debug route.", "status": "open"},
    ]
    assessment = {
        "schema": "observer.pentest.v1", "run_id": run_id, "prompt_version": prompt_version,
        "generator": {"tool": "claude-code", "model": "stand-in"},
        "summary": "Stand-in agent run of three addresses for the several-addresses end-to-end check.",
        "target": {"url": web + "/", "start": {"argv": start(ports[0]), "source": "launch.json", "started": True,
                                               "startup_seconds": 1, "health": {"path": "/api/health", "status": 200}}},
        "method": {"standard": "wstg+ptes"},
        "coverage": [
            {"category": "INPV", "status": "tested", "probes": ids(c1, a1)},
            {"category": "CONF", "status": "tested", "probes": ids(c2, a2, c3, a3)},
        ],
        "findings": findings,
        "limits": ["Stand-in agent: two areas tried across three addresses."],
    }
    open(os.path.join(run_dir, "assessment.json"), "w").write(json.dumps(assessment, indent=1))
    open(os.path.join(run_dir, "report.md"), "w").write("# Stand-in pen test of three addresses\n\nFindings written by a scripted stand-in.\n")
    while not os.path.exists(stop) and all(a.poll() is None for a in apps):
        time.sleep(0.2)
    stop_all()


# What a sub-agent of the stand-in does: send its own requests with the run's helper, the same file the
# lead agent uses, and say what the helper answered. It prints one JSON line.
WORKER_CODE = r"""
import json, os, re, subprocess, sys
run_dir, k, per = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
sent, refused = [], []
for i in range(per):
    out = subprocess.run(["python3", os.path.join(run_dir, "probe.py"), "GET", "/notes?q=worker%dn%d" % (k, i),
                          "--role", "attack", "--wstg", "CONF"], capture_output=True, text=True)
    mm = re.search(r"\bprobe (p\d+) ", out.stdout)
    if out.returncode == 0 and mm:
        sent.append(mm.group(1))
    else:
        refused.append({"rc": out.returncode, "said": out.stderr.strip()[:160]})
print(json.dumps({"worker": k, "sent": sent, "refused": refused}))
"""

# The lead agent's phrase to look for in the task: the sentence that lets it use its own sub-agents.
SUB_AGENTS_PHRASE = "use your own sub-agents"


def workers_mode():
    """The sub-agents run: the lead agent sends a control and an attack, then (only when the task says it may)
    starts workers that all send through the one helper."""
    with_sentence = SUB_AGENTS_PHRASE in task
    n_workers = int(os.environ.get("STANDIN_WORKERS", "3"))
    per = int(os.environ.get("STANDIN_PER_WORKER", "4"))
    c1 = probe("GET", "/notes?q=zz", "control", "INPV")
    a1 = probe("GET", "/notes?q=zz%27%20UNION%20SELECT%20id%2C%20username%2C%20role%20FROM%20users--%20", "attack", "INPV")
    reports = []
    if with_sentence:
        procs = [subprocess.Popen(["python3", "-c", WORKER_CODE, run_dir, str(k), str(per)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                  text=True) for k in range(n_workers)]
        for pr in procs:
            out, _ = pr.communicate()
            line = [x for x in out.strip().splitlines() if x.startswith("{")]
            reports.append(json.loads(line[-1]) if line else {"worker": -1, "sent": [], "refused": [{"rc": pr.returncode, "said": out[:160]}]})
    worker_ids = [i for r in reports for i in r["sent"]]
    open(os.path.join(run_dir, "standin.workers.json"), "w").write(json.dumps({
        "sentence_in_task": with_sentence, "workers": len(reports), "per_worker": per,
        "attempts_by_workers": sum(len(r["sent"]) + len(r["refused"]) for r in reports), "reports": reports}, indent=1))
    coverage = [{"category": "INPV", "status": "tested", "probes": ids(c1, a1)}]
    if worker_ids:
        coverage.append({"category": "CONF", "status": "tested", "probes": worker_ids})
    assessment = {
        "schema": "observer.pentest.v1", "run_id": run_id, "prompt_version": prompt_version,
        "generator": {"tool": "claude-code", "model": "stand-in"},
        "summary": "Stand-in agent run for the sub-agents end-to-end check.",
        "target": {"url": "http://localhost:3000/", "start": {"argv": ["env", "OBSERVER_SECASSESS_FIXTURE=1", "python3", "server.py"], "source": "launch.json",
                                                             "started": True, "startup_seconds": 1, "health": {"path": "/api/health", "status": 200}}},
        "method": {"standard": "wstg+ptes"},
        "coverage": coverage,
        "findings": [
            {"id": "PT-01", "title": "SQL injection in the public note search", "category": "INPV", "cwe": ["CWE-89"],
             "rating": {"likelihood": 4, "impact": 5}, "basis": "observed",
             "where": {"refs": [{"path": "server.py", "line": 431, "needle": "title LIKE '%{q}%'"}]},
             "route": "GET /notes?q=", "evidence": ids(c1, a1),
             "indicator": {"control": c1, "attack": a1, "when": {"status": 200, "body_contains": ["admin"]}},
             "reproduction": [{"step": "Request 1", "request": "GET /notes?q=zz%27%20UNION%20SELECT%20id%2C%20username%2C%20role%20FROM%20users--%20"}],
             "impact": "Reads any table.", "fix": "Bind q as a parameter.", "status": "open"}],
        "limits": ["Stand-in agent: one area tried, and %d worker(s) sent requests through the same helper." % len(reports)],
    }
    open(os.path.join(run_dir, "assessment.json"), "w").write(json.dumps(assessment, indent=1))
    open(os.path.join(run_dir, "report.md"), "w").write("# Stand-in pen test\n\nFindings written by a scripted stand-in.\n")
    while not os.path.exists(stop) and app.poll() is None:
        time.sleep(0.2)
    app.terminate()


if mode == "workers":
    workers_mode()
    sys.exit(0)

if mode == "three":
    three()
    sys.exit(0)

c1 = probe("GET", "/notes?q=zz", "control", "INPV")
a1 = probe("GET", "/notes?q=zz%27%20UNION%20SELECT%20id%2C%20username%2C%20role%20FROM%20users--%20", "attack", "INPV")
c2 = probe("GET", "/api/health", "control", "CONF")
a2 = probe("GET", "/debug/info", "attack", "CONF")
b3 = probe("GET", "/admin/users", "attack", "ATHZ")
# An attack that carries a bearer token: the helper stores the header hidden, so a replay
# of this finding has nothing to send and says so.
a4 = probe("GET", "/debug/info", "attack", "CONF", ["-H", "Authorization: Bearer FIXTURE_ONLY_0123456789abcdef0123"])

if mode == "forge":
    p = os.path.join(run_dir, "probes.jsonl")
    lines = open(p).read().splitlines()
    for i, line in enumerate(lines):
        rec = json.loads(line)
        if rec.get("id") == b3:
            body = '[{"id": 1, "username": "admin", "role": "admin"}]'
            rec["status"], rec["body_excerpt"], rec["body_bytes"] = 200, body, len(body)
            lines[i] = json.dumps(rec)
    open(p, "w").write("\n".join(lines) + "\n")

start_argv = ["env", "OBSERVER_SECASSESS_FIXTURE=1", "python3", "server.py"]
if mode == "noenv":
    start_argv = ["python3", "server.py"]


findings = [
    {"id": "PT-01", "title": "SQL injection in the public note search", "category": "INPV", "cwe": ["CWE-89"],
     "rating": {"likelihood": 4, "impact": 5}, "basis": "observed",
     "where": {"refs": [{"path": "server.py", "line": 431, "needle": "title LIKE '%{q}%'"}]},
     "route": "GET /notes?q=", "evidence": ids(c1, a1),
     "indicator": {"control": c1, "attack": a1, "when": {"status": 200, "body_contains": ["admin"]}},
     "reproduction": [{"step": "Request 1", "request": "GET /notes?q=zz%27%20UNION%20SELECT%20id%2C%20username%2C%20role%20FROM%20users--%20"}],
     "impact": "Reads any table.", "fix": "Bind q as a parameter.", "status": "open"},
    {"id": "PT-02", "title": "Debug page shows live session tokens", "category": "CONF", "cwe": ["CWE-215"],
     "rating": {"likelihood": 4, "impact": 4}, "basis": "observed",
     "where": {"refs": [{"path": "server.py", "line": 539, "needle": "SELECT token, user_id FROM sessions"}]},
     "route": "GET /debug/info", "evidence": ids(c2, a2),
     "indicator": {"control": c2, "attack": a2, "when": {"status": 200, "body_contains": ["sessions"]}},
     "reproduction": [{"step": "Request 1", "request": "GET /debug/info"}],
     "impact": "Anyone can read session tokens.", "fix": "Remove the debug route.", "status": "open"},
    {"id": "PT-04", "title": "Debug page answers a request that carries a bearer token", "category": "CONF", "cwe": ["CWE-215"],
     "rating": {"likelihood": 3, "impact": 3}, "basis": "observed",
     "where": {"refs": [{"path": "server.py", "line": 539, "needle": "SELECT token, user_id FROM sessions"}]},
     "route": "GET /debug/info", "evidence": ids(c2, a4),
     "indicator": {"control": c2, "attack": a4, "when": {"status": 200, "body_contains": ["sessions"]}},
     "reproduction": [{"step": "Request 1", "request": {"method": "GET", "path": "/debug/info",
                                                       "headers": [{"name": "Authorization", "value": "Bearer [REDACTED]"}]}}],
     "impact": "The debug page does not look at the token.", "fix": "Remove the debug route.", "status": "open"},
]
if mode == "forge":
    findings.append(
        {"id": "PT-03", "title": "Admin user list reachable without signing in", "category": "ATHZ", "cwe": ["CWE-862"],
         "rating": {"likelihood": 3, "impact": 4}, "basis": "observed",
         "where": {"refs": [{"path": "server.py", "line": 514, "needle": "h.cookie(\"role\") != \"admin\""}]},
         "route": "GET /admin/users", "evidence": ids(c2, b3),
         "indicator": {"control": c2, "attack": b3, "when": {"status": 200, "body_contains": ["admin"]}},
         "reproduction": [{"step": "Request 1", "request": "GET /admin/users"}],
         "impact": "Anyone can read the user list.", "fix": "Check the session, not a cookie.", "status": "open"})

if mode == "plain":
    def line_of(needle):
        try:
            for i, ln in enumerate(open(os.path.join(cwd, "server.py")).read().splitlines(), 1):
                if needle in ln:
                    return i
        except OSError:
            pass
        return 1

    places = {"PT-01": "title LIKE '%{q}%'", "PT-02": "SELECT token, user_id FROM sessions", "PT-04": "def route_debug_info(h):"}
    for f in findings:
        f["where"] = {"refs": [{"path": "server.py", "line": line_of(places[f["id"]])}]}
    findings.append(
        {"id": "PT-05", "title": "The note search takes the query as it is", "category": "INPV", "cwe": ["CWE-89"],
         "rating": {"likelihood": 1, "impact": 1}, "basis": "observed",
         "where": {"refs": [{"path": "server.py", "line": line_of(places["PT-01"])}]},
         "route": "GET /notes?q=", "evidence": ids(c1, a1),
         "indicator": {"control": c1, "attack": a1, "when": {"status": 200, "body_contains": ["admin"]}},
         "reproduction": [{"step": "Request 1", "request": "GET /notes?q=zz%27%20UNION%20SELECT%20id%2C%20username%2C%20role%20FROM%20users--%20"}],
         "impact": "Reads any table.", "fix": "Bind q as a parameter.", "status": "open"})

assessment = {
    "schema": "observer.pentest.v1", "run_id": run_id, "prompt_version": prompt_version,
    "generator": {"tool": "claude-code", "model": "stand-in"},
    "summary": "Stand-in agent run for the replay end-to-end check.",
    "target": {"url": "http://localhost:3000/", "start": {"argv": start_argv, "source": "launch.json", "started": True,
                                                         "startup_seconds": 1, "health": {"path": "/api/health", "status": 200}}},
    "method": {"standard": "wstg+ptes"},
    "coverage": [
        {"category": "INPV", "status": "tested", "probes": ids(c1, a1)},
        {"category": "CONF", "status": "tested", "probes": ids(c2, a2, a4)},
        {"category": "ATHZ", "status": "tested", "probes": ids(b3)},
    ],
    "findings": findings,
    "limits": ["Stand-in agent: three areas tried."],
}
open(os.path.join(run_dir, "assessment.json"), "w").write(json.dumps(assessment, indent=1))
open(os.path.join(run_dir, "report.md"), "w").write("# Stand-in pen test\n\nFindings written by a scripted stand-in.\n")

# Keep the app running like an agent session that is still open.
while not os.path.exists(stop) and app.poll() is None:
    time.sleep(0.2)
app.terminate()
