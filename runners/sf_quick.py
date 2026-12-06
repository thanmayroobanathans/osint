"""Pick SpiderFoot modules for a fast first-pass scan and print them comma-separated.

Quick mode = modules that read the target directly, are passive (don't touch
the target's own servers aggressively) and need no API key.

Usage (run with the spiderfoot folder on sys.path): python sf_quick.py TARGET
"""
import os
import sys

SF_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tools", "spiderfoot")
sys.path.insert(0, SF_DIR)

from spiderfoot import SpiderFootHelpers  # noqa: E402

EXTRAS = {
    "INTERNET_NAME": ["sfp_dnsresolve", "sfp_whois", "sfp_dnscommonsrv", "sfp_sslcert"],
    "DOMAIN_NAME": ["sfp_dnsresolve", "sfp_whois"],
    "IP_ADDRESS": ["sfp_dnsresolve", "sfp_whois"],
    "EMAILADDR": ["sfp_email"],
}


def main():
    target = sys.argv[1]
    ttype = SpiderFootHelpers.targetTypeFromString(target)
    if not ttype:
        sys.exit(f"SpiderFoot can't tell what kind of target '{target}' is")
    mods = SpiderFootHelpers.loadModulesAsDict(os.path.join(SF_DIR, "modules"), ["sfp_template.py"])
    pick = [
        name for name, m in mods.items()
        if ttype in m["consumes"]
        and "Passive" in m["group"]
        and not set(m["meta"].get("flags", [])) & {"apikey", "slow", "invasive", "tool"}
    ]
    pick += [m for m in EXTRAS.get(ttype, []) if m in mods and m not in pick]
    print(",".join(pick))


if __name__ == "__main__":
    main()
