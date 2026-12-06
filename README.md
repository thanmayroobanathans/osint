# OSINT Engine

One launcher for three tools:

| Tool | Input | What it finds |
|---|---|---|
| **Sherlock** | username | which of ~400 sites have a profile with that username |
| **Holehe** | email | which sites have an account registered to that email (via signup / forgot-password pages), plus masked recovery email or phone when a site shows them |
| **SpiderFoot** | username, email, domain, IP, phone, full name | automated recon: DNS, WHOIS, subdomains, certificates, breaches, linked accounts and more |

You give it a target, it picks the right tools, runs them in parallel and writes one `report.html`.

**Browser version:** `docs/` holds **FAHNDER**, a static web runner for GitHub Pages. It checks usernames, emails, domains and IPs from the visitor's browser using only public CORS-enabled APIs (GitHub, GitLab, Reddit, Hacker News, Chess.com, Lichess, Keybase, npm, PyPI, Gravatar, DNS-over-HTTPS, crt.sh, Wayback, RDAP), and turns everything else into labelled pivot links and search dorks. To publish it: repo **Settings → Pages → Deploy from a branch → `main` / `/docs`**.

## Setup (Windows, once)

1. Install **Python 3.10 to 3.14** from python.org. Tick **"Add python.exe to PATH"**.
2. Unzip this folder anywhere, e.g. `C:\osint-engine`.
3. Double-click **`setup.bat`**. It creates a `.venv` folder and installs everything (a few minutes).

## Use

Double-click **`run.bat`** for the menu, or use a terminal in this folder:

```
run.bat johndoe                         username  -> Sherlock + SpiderFoot
run.bat someone@gmail.com               email     -> Holehe + SpiderFoot
run.bat someone@gmail.com --pivot       ...also Sherlock on "someone"
run.bat example.com                     domain    -> SpiderFoot
run.bat 8.8.8.8                         IP        -> SpiderFoot
run.bat +919876543210                   phone     -> SpiderFoot
run.bat "name:Aaroh Tadas"              full name -> SpiderFoot
run.bat johndoe a@b.com example.com     several targets in one report
run.bat --web                           SpiderFoot's own web UI (http://127.0.0.1:5001)
```

If a target is detected as the wrong type (`john.doe` looks like a domain), force it with a prefix: `user:`, `email:`, `domain:`, `ip:`, `phone:`, `name:`.

### Options

| Option | Meaning |
|---|---|
| `--sf-mode quick` | default. Only passive, no-API-key modules that read the target directly. Minutes. |
| `--sf-mode passive` | every passive module, following leads. Can take 30+ min. |
| `--sf-mode all` | everything, including modules that touch the target's servers. Hours. |
| `--sf-mode off` | skip SpiderFoot |
| `--sf-minutes N` | time limit per SpiderFoot scan (partial results are kept) |
| `--sherlock-minutes N` | time limit per Sherlock search (default 8) |
| `--nsfw` | include NSFW sites in Sherlock |
| `--holehe-retries N` | extra, slower passes for sites that rate-limit Holehe (default 2, 0 = off) |
| `--holehe-wait N` | seconds before the first Holehe retry; doubles each time (default 30) |
| `--no-password-recovery` | skip Holehe checks that go through password-reset pages |
| `--no-open` | don't open the report automatically |

Press **Ctrl+C** at any time to stop all tools.

## Output

Each run gets a folder in `results\`:

```
results\2026-12-06_153433_johndoe\
  report.html          combined report (opens automatically)
  summary.json         everything in one machine-readable file
  sherlock\johndoe.csv every site checked, with Claimed / Available
  holehe\<email>.json  every site checked
  spiderfoot\<t>.json  every SpiderFoot event
```

SpiderFoot scans are also saved to its database (`data\spiderfoot\`), so `run.bat --web` shows them with graphs and CSV/GEXF export.

### Getting more from SpiderFoot

Many SpiderFoot modules (Hunter.io, Shodan, VirusTotal, HaveIBeenPwned...) need a free or paid API key. Open the web UI → **Settings**, paste keys into the modules you want, save. Those modules then run in `passive` / `all` mode.

## Notes

- Results are leads, not proof. Sherlock can give false positives, and a username match doesn't mean it's the same person. Open the links and check.
- Holehe sites rate-limit often. If many show as rate-limited, wait or switch network and retry.
- Use this on yourself (great for checking your own digital footprint), on systems you own, or with permission. Looking up private people without consent can break privacy law, including India's DPDP Act.

## Folder layout

```
engine.py              the launcher
runners\               small helpers (Holehe JSON output, SpiderFoot quick-mode module picker)
tools\sherlock         Sherlock 0.16.2   (MIT)
tools\holehe           Holehe 1.61       (GPL-3.0)
tools\spiderfoot       SpiderFoot 4.0.0  (MIT)
requirements.txt       combined dependencies (SpiderFoot's old pins relaxed so it installs on Python 3.10-3.14)
```

Linux / macOS: `./setup.sh` then `./run.sh` with the same arguments.
