#!/usr/bin/python3
"""Print a Debian default-policy module for this relay's configured interfaces."""
import argparse
import json
from pathlib import Path
import re

FAMILY = 6
DOMAIN = f"ipv{FAMILY}_relay_t"
SYSCTL = f"ipv{FAMILY}_relay_sysctl_t"


def proxy_rules(interfaces, domain):
    if not isinstance(interfaces, dict) or not interfaces:
        raise ValueError("expected a non-empty interfaces object")
    if not re.fullmatch(r"[a-z][a-z0-9_]*_t", domain):
        raise ValueError("invalid service domain")
    paths = {}
    names = set()
    for entry in interfaces.values():
        if not isinstance(entry, dict):
            raise ValueError("invalid interface entry")
        name = entry.get("ifname")
        if (not isinstance(name, str) or not re.fullmatch(r"[a-zA-Z0-9_.-]{1,15}", name)
                or name in {".", "..", "all", "default"}):
            raise ValueError("expected an explicit, safe interface name")
        if name in names:
            raise ValueError("duplicate interface name")
        names.add(name)
        if not isinstance(entry.get("master", False), bool):
            raise ValueError("master must be boolean")
        paths[f"/sys/net/ipv6/conf/{name}/proxy_ndp"] = SYSCTL
    if not paths:
        raise ValueError("no active interfaces")
    lines = [
        f"(type {SYSCTL})",
        f"(typeattributeset sysctl_type ({SYSCTL}))",
        f"(roletype object_r {SYSCTL})",
        f"(allow {domain} {SYSCTL} (file (getattr open read write)))",
    ]
    for path, label in sorted(paths.items()):
        lines.append(f'(genfscon proc "{path}" file (system_u object_r {label} ((s0) (s0))))')
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config", type=Path)
    parser.add_argument("--existing-domain", metavar="TYPE",
                        help="only emit proxy sysctl rules for an existing confined service")
    args = parser.parse_args()
    try:
        config = json.loads(args.config.read_bytes())
        rules = proxy_rules(config["interfaces"], args.existing_domain or DOMAIN)
        base = "" if args.existing_domain else Path(__file__).with_name(
            "service.cil").read_text(encoding="utf-8")
    except (OSError, KeyError, TypeError, ValueError) as err:
        parser.error(str(err))
    print(base + rules, end="")


if __name__ == "__main__":
    main()
