"""OSINT Engine: one launcher for Sherlock, Holehe and SpiderFoot.

    python engine.py                       interactive menu
    python engine.py TARGET [TARGET ...]   scan targets (type is auto-detected)
    python engine.py --web                 open the SpiderFoot web UI

Targets can be a username, an email, a domain, an IP, a phone number (+country code)
or a full name in quotes. Every run gets its own folder in results/ with the raw
output of each tool plus one combined report.html.
"""
import argparse
import csv
import html
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
import webbrowser
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

ROOT = os.path.dirname(os.path.abspath(__file__))
TOOLS = os.path.join(ROOT, "tools")
RUNNERS = os.path.join(ROOT, "runners")
RESULTS = os.path.join(ROOT, "results")
SF_DATA = os.path.join(ROOT, "data", "spiderfoot")
PY = sys.executable
WINDOWS = os.name == "nt"

SF_MODES = ("quick", "passive", "all", "off")
DEFAULT_SF_MINUTES = {"quick": 10, "passive": 45, "all": 120}

# ---------------------------------------------------------------- terminal output
if WINDOWS:
    os.system("")  # turns on colour codes in the Windows terminal


class C:
    B = "\033[1m"
    DIM = "\033[2m"
    G = "\033[92m"
    Y = "\033[93m"
    R = "\033[91m"
    CY = "\033[96m"
    X = "\033[0m"


_print_lock = threading.Lock()


def say(msg=""):
    with _print_lock:
        print(msg, flush=True)


BANNER = f"""{C.CY}{C.B}
   ___  ____ ___ _   _ _____   _____             _
  / _ \\/ ___|_ _| \\ | |_   _| | ____|_ __   __ _(_)_ __   ___
 | | | \\___ \\| ||  \\| | | |   |  _| | '_ \\ / _` | | '_ \\ / _ \\
 | |_| |___) | || |\\  | | |   | |___| | | | (_| | | | | |  __/
  \\___/|____/___|_| \\_| |_|   |_____|_| |_|\\__, |_|_| |_|\\___|
                                           |___/{C.X}
 {C.DIM}Sherlock + Holehe + SpiderFoot. Only scan yourself or targets you're allowed to investigate.{C.X}
"""

# ---------------------------------------------------------------- target detection
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[a-zA-Z]{2,}$")
IP_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}(/\d{1,2})?$")
PHONE_RE = re.compile(r"^\+\d[\d\s-]{6,}$")
DOMAIN_RE = re.compile(r"^(?=.{4,253}$)([a-zA-Z0-9-]{1,63}\.)+[a-zA-Z]{2,63}$")
USER_RE = re.compile(r"^[\w.\-]{2,64}$")


PREFIXES = {"user": "username", "username": "username", "email": "email", "domain": "domain",
            "ip": "ip", "phone": "phone", "name": "name"}


def detect(target):
    """Return (value, kind). Force a type with a prefix, e.g. user:john.doe or name:John Smith."""
    t = target.strip().strip("'\"")
    if ":" in t:
        pre, rest = t.split(":", 1)
        if pre.lower() in PREFIXES and rest.strip():
            return rest.strip(), PREFIXES[pre.lower()]
    if EMAIL_RE.match(t):
        return t, "email"
    if IP_RE.match(t):
        return t, "ip"
    if PHONE_RE.match(t):
        return t, "phone"
    if " " in t:
        return t, "name"
    if DOMAIN_RE.match(t):
        return t.lower(), "domain"
    if USER_RE.match(t):
        return t, "username"
    return t, None


def plan(target, kind, sf_mode, pivot):
    """Which tools to run for a target."""
    jobs = []
    if kind == "username":
        jobs.append(("sherlock", target))
    if kind == "email":
        jobs.append(("holehe", target))
        if pivot:
            jobs.append(("sherlock", target.split("@")[0]))
    if sf_mode != "off":
        sf_t = f'"{target}"' if kind in ("username", "name") else target.replace(" ", "").replace("-", "") if kind == "phone" else target
        jobs.append(("spiderfoot", sf_t))
    return jobs


def safe_name(s):
    return re.sub(r"[^\w.\-@]+", "_", s).strip("_")[:60] or "target"


# ---------------------------------------------------------------- process helper
def tool_env(extra_path=None):
    env = os.environ.copy()
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONUNBUFFERED"] = "1"
    env["SPIDERFOOT_DATA"] = SF_DATA
    if extra_path:
        env["PYTHONPATH"] = extra_path + os.pathsep + env.get("PYTHONPATH", "")
    return env


def kill_tree(proc):
    try:
        if WINDOWS:
            subprocess.run(["taskkill", "/T", "/F", "/PID", str(proc.pid)], capture_output=True)
        else:
            os.killpg(proc.pid, signal.SIGKILL)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass


_children = set()


def run_proc(cmd, cwd, env, timeout, log_path):
    """Run a command, send its output to log_path, kill it (and its children) on timeout."""
    kw = {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP} if WINDOWS else {"start_new_session": True}
    with open(log_path, "w", encoding="utf-8", errors="replace") as log:
        proc = subprocess.Popen(cmd, cwd=cwd, env=env, stdout=log, stderr=subprocess.STDOUT,
                                stdin=subprocess.DEVNULL, **kw)
        _children.add(proc)
        timed_out = False
        try:
            proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            kill_tree(proc)
            proc.wait()
        finally:
            _children.discard(proc)
    with open(log_path, encoding="utf-8", errors="replace") as f:
        return proc.returncode, timed_out, f.read()


# ---------------------------------------------------------------- tools
def run_sherlock(username, outdir, opts):
    folder = os.path.join(outdir, "sherlock")
    os.makedirs(folder, exist_ok=True)
    log = os.path.join(folder, f"{safe_name(username)}.log")
    base = [PY, "-m", "sherlock_project", username, "--csv", "--print-all", "--folderoutput", folder,
            "--no-color", "--timeout", "20"]
    if opts.nsfw:
        base.append("--nsfw")
    cwd = os.path.join(TOOLS, "sherlock")
    env = tool_env(cwd)
    rc, timed_out, out = run_proc(base, cwd, env, opts.sherlock_minutes * 60, log)
    if rc != 0 and not timed_out:
        # usually the online site list couldn't be fetched: fall back to the bundled list
        rc, timed_out, out = run_proc(base + ["--local"], cwd, env, opts.sherlock_minutes * 60, log)

    found, checked = [], 0
    csv_path = os.path.join(folder, f"{username}.csv")
    if os.path.exists(csv_path):
        with open(csv_path, encoding="utf-8") as f:
            for row in csv.DictReader(f):
                checked += 1
                if row.get("exists") == "Claimed":
                    found.append({"site": row["name"], "url": row["url_user"],
                                  "response_time_s": row.get("response_time_s")})
    else:  # timed out before writing the CSV: recover hits from the console log
        for m in re.finditer(r"\[\+\]\s*([^:]+):\s*(https?://\S+)", out):
            found.append({"site": m.group(1).strip(), "url": m.group(2)})
    status = "timeout" if timed_out else ("ok" if rc == 0 or found else "error")
    return {"tool": "sherlock", "query": username, "status": status, "found": found,
            "checked": checked, "log": os.path.relpath(log, outdir)}


def run_holehe(email, outdir, opts):
    folder = os.path.join(outdir, "holehe")
    os.makedirs(folder, exist_ok=True)
    out_json = os.path.join(folder, f"{safe_name(email)}.json")
    log = os.path.join(folder, f"{safe_name(email)}.log")
    cmd = [PY, os.path.join(RUNNERS, "holehe_runner.py"), email, out_json, "--timeout", "15",
           "--retries", str(opts.holehe_retries), "--retry-wait", str(opts.holehe_wait)]
    if opts.no_password_recovery:
        cmd.append("--no-password-recovery")
    rc, timed_out, _ = run_proc(cmd, ROOT, tool_env(os.path.join(TOOLS, "holehe")), 10 * 60, log)
    used, limited, errors, checked = [], [], 0, 0
    if os.path.exists(out_json):
        with open(out_json, encoding="utf-8") as f:
            res = json.load(f)["results"]
        checked = len(res)
        for r in res:
            if r.get("exists"):
                used.append(r)
            elif r.get("rateLimit"):
                limited.append(r["domain"])
            elif r.get("error"):
                errors += 1
    status = "timeout" if timed_out else ("ok" if checked and errors < checked else "error")
    return {"tool": "holehe", "query": email, "status": status, "found": used, "checked": checked,
            "rate_limited": limited, "errors": errors, "log": os.path.relpath(log, outdir)}


_sf_lock = threading.Lock()  # SpiderFoot scans share one database, so run them one at a time


def parse_sf_stream(text):
    """SpiderFoot prints a JSON array one event at a time; read whatever arrived, even if cut off."""
    dec, events, i = json.JSONDecoder(), [], text.find("[")
    if i < 0:
        return events
    i += 1
    while i < len(text):
        while i < len(text) and text[i] in " \r\n\t,":
            i += 1
        if i >= len(text) or text[i] != "{":
            break
        try:
            obj, i = dec.raw_decode(text, i)
            events.append(obj)
        except ValueError:
            break
    return events


def run_spiderfoot(target, outdir, opts):
    folder = os.path.join(outdir, "spiderfoot")
    os.makedirs(folder, exist_ok=True)
    name = safe_name(target.strip('"'))
    log = os.path.join(folder, f"{name}.raw.txt")
    sf_dir = os.path.join(TOOLS, "spiderfoot")
    env = tool_env()
    cmd = [PY, "sf.py", "-s", target, "-o", "json", "-q", "-max-threads", "10"]
    if opts.sf_mode == "quick":
        mods = subprocess.run([PY, os.path.join(RUNNERS, "sf_quick.py"), target], env=env,
                              capture_output=True, text=True).stdout.strip()
        if not mods:
            return {"tool": "spiderfoot", "query": target, "status": "error", "found": [],
                    "note": "SpiderFoot couldn't work out a module list for this target."}
        cmd += ["-m", mods]
    else:
        cmd += ["-u", opts.sf_mode]
    minutes = opts.sf_minutes or DEFAULT_SF_MINUTES[opts.sf_mode]
    with _sf_lock:
        rc, timed_out, out = run_proc(cmd, sf_dir, env, minutes * 60, log)
    events = parse_sf_stream(out)
    with open(os.path.join(folder, f"{name}.json"), "w", encoding="utf-8") as f:
        json.dump(events, f, indent=1)
    note = None
    if "Could not update TLD list" in out:
        note = "SpiderFoot couldn't download the TLD list - check your internet connection."
    elif timed_out:
        note = f"Stopped after {minutes} min (use --sf-minutes to give it longer). Partial results kept."
    failed = note is not None and not timed_out or (not events and "Traceback" in out)
    status = "timeout" if timed_out else ("error" if failed else "ok")
    return {"tool": "spiderfoot", "query": target, "status": status, "found": events, "note": note,
            "mode": opts.sf_mode, "log": os.path.relpath(log, outdir)}


RUNNERS_BY_TOOL = {"sherlock": run_sherlock, "holehe": run_holehe, "spiderfoot": run_spiderfoot}


# ---------------------------------------------------------------- report
CSS = """
:root{--bg:#0f1216;--card:#171b21;--line:#262c35;--ink:#e6e9ee;--mute:#8a94a3;--acc:#4fd1c5;--ok:#5ad17a;--warn:#e8b84a;--bad:#ef6b6b}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 system-ui,-apple-system,Segoe UI,sans-serif}
main{max-width:1000px;margin:0 auto;padding:28px 18px 60px}
h1{font-size:24px;margin:0 0 4px}h2{font-size:18px;margin:34px 0 10px;border-bottom:1px solid var(--line);padding-bottom:6px}
h3{font-size:15px;margin:18px 0 8px;color:var(--acc)}.mute{color:var(--mute)}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:10px;margin-top:18px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:12px 14px}
.card b{display:block;font-size:26px}.card span{color:var(--mute);font-size:13px}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:10px;overflow:hidden;font-size:14px}
th,td{text-align:left;padding:7px 10px;border-bottom:1px solid var(--line);vertical-align:top;word-break:break-word}
th{color:var(--mute);font-weight:600;font-size:12px;text-transform:uppercase;letter-spacing:.04em}
a{color:var(--acc);text-decoration:none}a:hover{text-decoration:underline}
.pill{display:inline-block;border-radius:99px;padding:1px 9px;font-size:12px;border:1px solid}
.ok{color:var(--ok);border-color:var(--ok)}.timeout{color:var(--warn);border-color:var(--warn)}.error{color:var(--bad);border-color:var(--bad)}
details{background:var(--card);border:1px solid var(--line);border-radius:10px;margin:6px 0;padding:6px 12px}
summary{cursor:pointer;padding:4px 0}details ul{margin:6px 0 8px;padding-left:20px}details li{margin:2px 0;word-break:break-word}
.note{color:var(--warn);font-size:14px}
"""


def esc(x):
    return html.escape(str(x if x is not None else ""))


def link(url):
    u = str(url)
    return f'<a href="{esc(u)}" target="_blank" rel="noopener noreferrer">{esc(u)}</a>' if u.startswith(("http://", "https://")) else esc(u)


def pill(status):
    return f'<span class="pill {esc(status)}">{esc(status)}</span>'


def build_report(run_dir, targets, results, started):
    secs = int(time.time() - started)
    sher = [r for r in results if r["tool"] == "sherlock"]
    hole = [r for r in results if r["tool"] == "holehe"]
    spid = [r for r in results if r["tool"] == "spiderfoot"]
    p = [f"<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>"
         f"<title>OSINT report - {esc(', '.join(t for t, _ in targets))}</title><style>{CSS}</style></head><body><main>",
         f"<h1>OSINT report</h1><div class='mute'>{esc(datetime.now().strftime('%d %b %Y, %H:%M'))} &middot; took {secs // 60}m {secs % 60}s</div>",
         "<div class='cards'>"]
    for t, kind in targets:
        p.append(f"<div class='card'><span>{esc(kind)}</span><div>{esc(t)}</div></div>")
    p.append(f"<div class='card'><b>{sum(len(r['found']) for r in sher)}</b><span>accounts by username</span></div>")
    p.append(f"<div class='card'><b>{sum(len(r['found']) for r in hole)}</b><span>sites using the email</span></div>")
    p.append(f"<div class='card'><b>{sum(len(r['found']) for r in spid)}</b><span>SpiderFoot findings</span></div></div>")

    if sher:
        p.append("<h2>Sherlock: username across sites</h2>")
        for r in sher:
            p.append(f"<h3>{esc(r['query'])} {pill(r['status'])} <span class='mute'>{len(r['found'])} found"
                     f"{' of ' + str(r['checked']) + ' checked' if r['checked'] else ''}</span></h3>")
            if r["found"]:
                p.append("<table><tr><th>Site</th><th>Profile</th></tr>")
                p += [f"<tr><td>{esc(f['site'])}</td><td>{link(f['url'])}</td></tr>" for f in r["found"]]
                p.append("</table>")
            p.append("<p class='mute'>Sherlock only checks whether a profile URL exists - open each one to confirm it's the same person.</p>")

    if hole:
        p.append("<h2>Holehe: sites registered with the email</h2>")
        for r in hole:
            p.append(f"<h3>{esc(r['query'])} {pill(r['status'])} <span class='mute'>{len(r['found'])} used of {r['checked']} checked</span></h3>")
            if r["found"]:
                p.append("<table><tr><th>Site</th><th>Recovery email</th><th>Recovery phone</th><th>Other</th></tr>")
                for f in r["found"]:
                    p.append(f"<tr><td>{esc(f.get('domain'))}</td><td>{esc(f.get('emailrecovery') or '')}</td>"
                             f"<td>{esc(f.get('phoneNumber') or '')}</td><td>{esc(f.get('others') or '')}</td></tr>")
                p.append("</table>")
            if r.get("errors"):
                p.append(f"<p class='note'>{r['errors']} site(s) errored and couldn't be checked.</p>")
            if r.get("rate_limited"):
                p.append(f"<p class='note'>Still rate-limited after retries, so unknown (not \"unused\"): {esc(', '.join(r['rate_limited']))}. "
                         "Run again later or from another network to fill these in.</p>")

    if spid:
        p.append("<h2>SpiderFoot</h2>")
        for r in spid:
            p.append(f"<h3>{esc(r['query'])} {pill(r['status'])} <span class='mute'>{len(r['found'])} findings, {esc(r.get('mode', ''))} mode</span></h3>")
            if r.get("note"):
                p.append(f"<p class='note'>{esc(r['note'])}</p>")
            groups = {}
            for e in r["found"]:
                groups.setdefault(e.get("type", "Other"), []).append(e)
            for typ in sorted(groups, key=lambda k: -len(groups[k])):
                items = groups[typ]
                p.append(f"<details><summary><b>{esc(typ)}</b> <span class='mute'>({len(items)})</span></summary><ul>")
                seen = set()
                for e in items:
                    d = str(e.get("data", ""))
                    if d in seen:
                        continue
                    seen.add(d)
                    short = d if len(d) < 600 else d[:600] + "..."
                    p.append(f"<li>{link(short) if short.startswith('http') else esc(short)} "
                             f"<span class='mute'>&middot; {esc(e.get('module', ''))}</span></li>")
                p.append("</ul></details>")
        p.append("<p class='mute'>Every SpiderFoot scan is also saved in the web UI (<code>run.bat --web</code>) with graphs and exports.</p>")

    p.append("</main></body></html>")
    path = os.path.join(run_dir, "report.html")
    with open(path, "w", encoding="utf-8") as f:
        f.write("".join(p))
    return path


# ---------------------------------------------------------------- main scan
def scan(targets, opts):
    started = time.time()
    resolved = []
    for raw in targets:
        t, kind = detect(raw)
        if not kind:
            say(f"{C.R}Skipping '{raw}': can't tell what it is. Add a prefix like user:, email:, domain:, name:{C.X}")
            continue
        resolved.append((t, kind))
    if not resolved:
        return None

    stamp = datetime.now().strftime("%Y-%m-%d_%H%M%S")
    run_dir = os.path.join(RESULTS, f"{stamp}_{safe_name(resolved[0][0])}")
    os.makedirs(run_dir, exist_ok=True)
    os.makedirs(SF_DATA, exist_ok=True)

    jobs = []
    for t, kind in resolved:
        jobs += plan(t, kind, opts.sf_mode, opts.pivot)
        say(f"{C.B}{t}{C.X} {C.DIM}({kind}){C.X}")
    say(f"\nRunning {len(jobs)} job(s). Results -> {C.CY}{run_dir}{C.X}\n")

    running = {}

    def job(tool, query):
        key = f"{tool}: {query}"
        running[key] = time.time()
        say(f"  {C.Y}>{C.X} {key} started")
        try:
            r = RUNNERS_BY_TOOL[tool](query, run_dir, opts)
        except Exception as e:  # keep the other tools going if one crashes
            r = {"tool": tool, "query": query, "status": "error", "found": [], "note": repr(e)}
        took = int(time.time() - running.pop(key))
        col = C.G if r["status"] == "ok" else C.Y if r["status"] == "timeout" else C.R
        say(f"  {col}#{C.X} {key} {col}{r['status']}{C.X}: {len(r['found'])} result(s) in {took // 60}m {took % 60}s")
        return r

    stop = threading.Event()

    def heartbeat():
        while not stop.wait(30):
            if running:
                now = time.time()
                say(C.DIM + "  ... still running: " + ", ".join(
                    f"{k} ({int(now - s) // 60}m{int(now - s) % 60:02d}s)" for k, s in list(running.items())) + C.X)

    threading.Thread(target=heartbeat, daemon=True).start()
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(lambda j: job(*j), jobs))
    stop.set()

    with open(os.path.join(run_dir, "summary.json"), "w", encoding="utf-8") as f:
        json.dump({"targets": resolved, "results": results}, f, indent=1, default=str)
    report = build_report(run_dir, resolved, results, started)
    say(f"\n{C.G}{C.B}Done.{C.X} Report: {C.CY}{report}{C.X}")
    if not opts.no_open:
        webbrowser.open("file://" + report.replace("\\", "/") if not WINDOWS else report)
    return report


# ---------------------------------------------------------------- SpiderFoot web UI
def web_ui(port=5001):
    os.makedirs(SF_DATA, exist_ok=True)
    url = f"http://127.0.0.1:{port}"
    say(f"Starting SpiderFoot web UI at {C.CY}{url}{C.X}  (press Ctrl+C here to stop it)")
    proc = subprocess.Popen([PY, "sf.py", "-l", f"127.0.0.1:{port}"], cwd=os.path.join(TOOLS, "spiderfoot"), env=tool_env())
    _children.add(proc)
    import urllib.request
    for _ in range(60):  # wait until the server answers before opening the browser
        time.sleep(0.5)
        try:
            if urllib.request.urlopen(url, timeout=2).status == 200:
                break
        except Exception:
            pass
    webbrowser.open(url)
    try:
        proc.wait()
    except KeyboardInterrupt:
        kill_tree(proc)
        say("Web UI stopped.")
    finally:
        _children.discard(proc)


# ---------------------------------------------------------------- interactive menu
def ask(prompt, default=""):
    try:
        v = input(prompt).strip()
    except EOFError:
        v = ""
    return v or default


def menu(opts):
    say(BANNER)
    while True:
        say(f"""{C.B}What do you want to do?{C.X}
  1) Scan a target (username, email, domain, IP, phone, "Full Name")
  2) Open the SpiderFoot web UI
  3) Open the results folder
  0) Exit""")
        c = ask("> ")
        if c == "1":
            raw = ask("Target(s), separated by commas: ")
            targets = [t.strip() for t in raw.split(",") if t.strip()]
            if not targets:
                continue
            for t in targets:
                v, k = detect(t)
                say(f"  {v} -> {k or 'unknown'}")
            say(f"  {C.DIM}(wrong type? re-enter with a prefix, e.g. user:john.doe){C.X}")
            mode = ask(f"SpiderFoot depth [quick/passive/all/off] (Enter = quick): ", "quick").lower()
            opts.sf_mode = mode if mode in SF_MODES else "quick"
            if any(detect(t)[1] == "email" for t in targets):
                opts.pivot = ask("Also run Sherlock on the part before the @? [y/N]: ", "n").lower().startswith("y")
            say("")
            scan(targets, opts)
            say("")
        elif c == "2":
            web_ui()
        elif c == "3":
            os.makedirs(RESULTS, exist_ok=True)
            if WINDOWS:
                os.startfile(RESULTS)
            else:
                webbrowser.open("file://" + RESULTS)
        elif c in ("0", "q", "exit"):
            return


def main():
    ap = argparse.ArgumentParser(description="OSINT Engine: Sherlock + Holehe + SpiderFoot in one command.")
    ap.add_argument("targets", nargs="*", help="username, email, domain, IP, +phone or \"Full Name\"")
    ap.add_argument("--sf-mode", choices=SF_MODES, default="quick",
                    help="SpiderFoot depth: quick (default, ~minutes), passive, all (hours), off")
    ap.add_argument("--sf-minutes", type=int, help="time limit for each SpiderFoot scan")
    ap.add_argument("--sherlock-minutes", type=int, default=8, help="time limit for each Sherlock search")
    ap.add_argument("--pivot", action="store_true", help="for emails, also run Sherlock on the part before the @")
    ap.add_argument("--nsfw", action="store_true", help="include NSFW sites in Sherlock")
    ap.add_argument("--holehe-retries", type=int, default=2,
                    help="extra, slower passes for sites that rate-limit Holehe (default 2, 0 = off)")
    ap.add_argument("--holehe-wait", type=int, default=30,
                    help="seconds to wait before the first Holehe retry; doubles each time (default 30)")
    ap.add_argument("--no-password-recovery", action="store_true",
                    help="skip Holehe's checks that go through password-recovery pages")
    ap.add_argument("--no-open", action="store_true", help="don't open the report in the browser")
    ap.add_argument("--web", action="store_true", help="start the SpiderFoot web UI")
    opts = ap.parse_args()

    def on_ctrl_c(*_):
        for p in list(_children):
            kill_tree(p)
        say(f"\n{C.Y}Stopped.{C.X}")
        os._exit(1)

    if opts.web:
        return web_ui()
    signal.signal(signal.SIGINT, on_ctrl_c)  # Ctrl+C stops every tool cleanly
    if opts.targets:
        say(BANNER)
        scan(opts.targets, opts)
    else:
        menu(opts)


if __name__ == "__main__":
    main()
