# OSINT Engine

A single launcher for three established open-source intelligence tools. Give it one or more targets; it detects each target's type, runs the right tools in parallel and combines the results into one HTML report.

| Tool | Input | What it finds |
|---|---|---|
| **Sherlock** | username | which of ~400 sites have a profile with that username |
| **Holehe** | email | which sites have an account registered to that email (through signup and password-reset pages), plus masked recovery email or phone where a site shows them |
| **SpiderFoot** | username, email, domain, IP, phone, full name | automated reconnaissance: DNS, WHOIS, subdomains, certificates, breaches, linked accounts and more |

> **Responsible use.** Use this on yourself (to audit your own digital footprint), on systems you own, or with explicit permission. Looking up private individuals without consent can break privacy law, including India's Digital Personal Data Protection (DPDP) Act.

## Installation

**Windows**

1. Install Python 3.10–3.14 from python.org and tick **Add python.exe to PATH**.
2. Unzip this folder, for example to `C:\osint-engine`.
3. Run **`setup.bat`**. It creates a `.venv` and installs all dependencies (a few minutes).

**Linux / macOS**

```sh
./setup.sh
```

## Usage

Run `run.bat` (Windows) or `./run.sh` (Linux/macOS) with no arguments for an interactive menu, or pass targets directly:

```text
run.bat johndoe                         username  -> Sherlock + SpiderFoot
run.bat someone@gmail.com               email     -> Holehe + SpiderFoot
run.bat someone@gmail.com --pivot       ...and Sherlock on "someone"
run.bat example.com                     domain    -> SpiderFoot
run.bat 8.8.8.8                         IP        -> SpiderFoot
run.bat +919876543210                   phone     -> SpiderFoot
run.bat "name:Jane Doe"                 full name -> SpiderFoot
run.bat johndoe a@b.com example.com     several targets, one report
run.bat --web                           SpiderFoot web UI at http://127.0.0.1:5001
```

If a target is detected as the wrong type (for example `john.doe` looks like a domain), force it with a prefix: `user:`, `email:`, `domain:`, `ip:`, `phone:` or `name:`.

Press **Ctrl+C** at any time to stop all tools.

### Options

| Option | Meaning |
|---|---|
| `--sf-mode quick` | Default. Only passive modules that need no API key and read the target directly. Minutes. |
| `--sf-mode passive` | Every passive module, following leads. Can take 30+ minutes. |
| `--sf-mode all` | Everything, including modules that touch the target's servers. Hours. |
| `--sf-mode off` | Skip SpiderFoot. |
| `--sf-minutes N` | Time limit per SpiderFoot scan; partial results are kept. |
| `--sherlock-minutes N` | Time limit per Sherlock search (default 8). |
| `--pivot` | For emails, also run Sherlock on the part before the `@`. |
| `--nsfw` | Include NSFW sites in Sherlock. |
| `--holehe-retries N` | Extra, slower passes for sites that rate-limit Holehe (default 2; 0 turns it off). |
| `--holehe-wait N` | Seconds before the first Holehe retry; doubles each time (default 30). |
| `--no-password-recovery` | Skip Holehe checks that go through password-reset pages. |
| `--no-open` | Do not open the report automatically. |

## Output

Each run writes a timestamped folder under `results/`:

```text
results/2026-12-06_153433_johndoe/
  report.html           combined report (opens automatically)
  summary.json          all results in one machine-readable file
  sherlock/johndoe.csv  every site checked, with Claimed / Available
  holehe/<email>.json   every site checked
  spiderfoot/<t>.json   every SpiderFoot event
```

SpiderFoot scans are also stored in its own database (`data/spiderfoot/`), so `--web` shows them with graphs and CSV/GEXF export.

### Getting more from SpiderFoot

Many SpiderFoot modules (Hunter.io, Shodan, VirusTotal, Have I Been Pwned and others) need a free or paid API key. Open the web UI, go to **Settings**, add keys to the modules you want and save; those modules then run in `passive` and `all` modes.

## Browser version: FAHNDER

`docs/` contains **FAHNDER**, a static web runner published with GitHub Pages: https://thanmayroobanathans.github.io/osint/

It checks usernames, emails, domains and IPs directly from the visitor's browser, using only public CORS-enabled APIs (GitHub, GitLab, Reddit, Hacker News, Chess.com, Lichess, Keybase, npm, PyPI, Gravatar, DNS-over-HTTPS, crt.sh, Wayback and RDAP). Everything else becomes labelled pivot links and search queries. To publish it from a fork: *Settings → Pages → Deploy from a branch → `main` / `/docs`*.

## Interpreting results

- Results are **leads, not proof**. Sherlock can report false positives, and a matching username does not mean the same person. Open the links and verify.
- Holehe's sites rate-limit often. If many show as rate-limited, wait or change network and retry.

## Project structure

```text
engine.py          the launcher: target detection, parallel runs, report
runners/           helpers: Holehe JSON output, SpiderFoot quick-mode module picker
tools/sherlock     Sherlock 0.16.2   (MIT)
tools/holehe       Holehe 1.61       (GPL-3.0)
tools/spiderfoot   SpiderFoot 4.0.0  (MIT)
docs/              FAHNDER browser version
requirements.txt   combined dependencies (SpiderFoot's old pins relaxed for Python 3.10–3.14)
setup.* / run.*    setup and launch scripts for Windows and Linux/macOS
```

## Licensing

The bundled tools keep their own licences, listed above and included in each tool's folder. Holehe is GPL-3.0, so redistributing this bundle must respect its terms.
