"""Run holehe's site modules against one email and write the results as JSON.

Used by engine.py. Calls holehe's own modules directly, so it skips holehe's
auto-update check (which tries to pip-install new versions on every run).

Rate limits: the first pass checks every site at once (fast). Sites that come
back rate-limited or errored are then retried a few at a time after a pause,
which is usually enough for the site's limit to reset.

Usage: python holehe_runner.py EMAIL OUTPUT.json [--timeout 10] [--retries 2]
                               [--retry-wait 30] [--no-password-recovery]
"""
import argparse
import json
import sys
import time

import httpx
import trio

from holehe.core import import_submodules, get_functions, launch_module, is_email


def needs_retry(r):
    return r.get("rateLimit") or r.get("error")


async def check(websites, email, timeout, limit=None):
    """Run modules; limit = how many run at the same time (None = all)."""
    out = []
    limiter = trio.CapacityLimiter(limit) if limit else None
    async with httpx.AsyncClient(timeout=timeout) as client:

        async def one(site):
            if limiter:
                async with limiter:
                    await launch_module(site, email, client, out)
                    await trio.sleep(1.5)  # space requests out
            else:
                await launch_module(site, email, client, out)

        async with trio.open_nursery() as nursery:
            for site in websites:
                nursery.start_soon(one, site)
    return out


async def run(email, timeout, nopasswordrecovery, retries, wait):
    modules = import_submodules("holehe.modules")
    websites = get_functions(modules, argparse.Namespace(nopasswordrecovery=nopasswordrecovery))
    key = lambda name: str(name).lower()  # a few modules report e.g. "Facebook" for facebook()
    by_name = {key(w.__name__): w for w in websites}

    results = {key(r["name"]): r for r in await check(websites, email, timeout)}
    for attempt in range(1, retries + 1):
        todo_names = {n for n, r in results.items() if needs_retry(r) and n in by_name}
        todo = [by_name[n] for n in todo_names]
        if not todo:
            break
        pause = wait * attempt
        print(f"[~] {len(todo)} site(s) rate-limited or errored; retry {attempt}/{retries} in {pause}s, a few at a time", flush=True)
        await trio.sleep(pause)
        for r in await check(todo, email, timeout + 5, limit=3):
            if key(r["name"]) in todo_names:
                r["retried"] = attempt
                results[key(r["name"])] = r
        left = sum(1 for r in results.values() if needs_retry(r))
        print(f"[~] after retry {attempt}: {left} still rate-limited/errored", flush=True)
    return sorted(results.values(), key=lambda r: r["name"])


def main():
    p = argparse.ArgumentParser()
    p.add_argument("email")
    p.add_argument("output")
    p.add_argument("--timeout", type=int, default=10)
    p.add_argument("--retries", type=int, default=2, help="extra passes for rate-limited sites (0 = none)")
    p.add_argument("--retry-wait", type=int, default=30, help="seconds before the first retry (doubles after)")
    p.add_argument("--no-password-recovery", action="store_true")
    a = p.parse_args()

    if not is_email(a.email):
        sys.exit(f"Not a valid email: {a.email}")

    start = time.time()
    results = trio.run(run, a.email, a.timeout, a.no_password_recovery, a.retries, a.retry_wait)
    with open(a.output, "w", encoding="utf-8") as f:
        json.dump({"email": a.email, "seconds": round(time.time() - start, 1), "results": results}, f, indent=2)

    used = [r for r in results if r.get("exists")]
    for r in used:
        extra = [str(r[k]) for k in ("emailrecovery", "phoneNumber", "others") if r.get(k)]
        print(f"[+] {r['domain']}" + (f"  ({'; '.join(extra)})" if extra else ""))
    limited = [r["domain"] for r in results if needs_retry(r)]
    print(f"{len(used)} used / {len(results)} sites checked / {len(limited)} still rate-limited or errored")


if __name__ == "__main__":
    main()
