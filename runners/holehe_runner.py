"""Run holehe's site modules against one email and write the results as JSON.

Used by engine.py. Calls holehe's own modules directly, so it skips holehe's
auto-update check (which tries to pip-install new versions on every run).

Usage: python holehe_runner.py EMAIL OUTPUT.json [--timeout 10] [--no-password-recovery]
"""
import argparse
import json
import sys
import time

import httpx
import trio

from holehe.core import import_submodules, get_functions, launch_module, is_email


async def run(email, timeout, nopasswordrecovery):
    modules = import_submodules("holehe.modules")
    websites = get_functions(modules, argparse.Namespace(nopasswordrecovery=nopasswordrecovery))
    client = httpx.AsyncClient(timeout=timeout)
    out = []
    async with trio.open_nursery() as nursery:
        for website in websites:
            nursery.start_soon(launch_module, website, email, client, out)
    await client.aclose()
    return sorted(out, key=lambda r: r["name"])


def main():
    p = argparse.ArgumentParser()
    p.add_argument("email")
    p.add_argument("output")
    p.add_argument("--timeout", type=int, default=10)
    p.add_argument("--no-password-recovery", action="store_true")
    a = p.parse_args()

    if not is_email(a.email):
        sys.exit(f"Not a valid email: {a.email}")

    start = time.time()
    results = trio.run(run, a.email, a.timeout, a.no_password_recovery)
    with open(a.output, "w", encoding="utf-8") as f:
        json.dump({"email": a.email, "seconds": round(time.time() - start, 1), "results": results}, f, indent=2)

    used = [r for r in results if r.get("exists")]
    for r in used:
        extra = [str(r[k]) for k in ("emailrecovery", "phoneNumber", "others") if r.get(k)]
        print(f"[+] {r['domain']}" + (f"  ({'; '.join(extra)})" if extra else ""))
    print(f"{len(used)} used / {len(results)} sites checked")


if __name__ == "__main__":
    main()
