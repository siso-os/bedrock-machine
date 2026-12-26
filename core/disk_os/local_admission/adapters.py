"""Render a pf anchor or an nftables table for an isolated network namespace.

No install or reload operation. Inspectors read the current namespace and never
resolve names. An operator supplies the observed rules with the signed snapshot.
"""
import json
import re
import subprocess

from ..release_receiver.errors import Refused

PF = """pass out quick on lo0 inet from 127.0.0.0/8 to 127.0.0.0/8 no state
pass out quick on lo0 inet6 from ::1 to ::1 no state
block drop out quick inet all
block drop out quick inet6 all
"""
NFT = """table inet bedrock {
    chain output {
        type filter hook output priority 0; policy drop;
        oifname "lo" ip saddr 127.0.0.0/8 ip daddr 127.0.0.0/8 accept
        oifname "lo" ip6 saddr ::1 ip6 daddr ::1 accept
        meta nfproto ipv4 counter drop
        meta nfproto ipv6 counter drop
    }
    chain forward {
        type filter hook forward priority 0; policy drop;
    }
}
"""


def render_platform_policy(platform):
    if platform == "darwin":
        return PF
    if platform == "linux":
        return NFT
    raise Refused("REJECT_UNSUPPORTED_PLATFORM")


def parse_platform_policy(platform, rules):
    """Accept just the emitted grammar, in order. An extra pass can undo a block."""
    expected = render_platform_policy(platform)
    if not isinstance(rules, str):
        raise Refused("REJECT_INVALID_PLATFORM_POLICY")
    lines = [line.strip() for line in rules.split("\n") if line.strip()]
    ipv6 = "block drop out quick inet6 all" if platform == "darwin" else "meta nfproto ipv6 counter drop"
    if ipv6 not in lines:
        raise Refused("REJECT_MISSING_IPV6_CONTROL")
    if lines != [line.strip() for line in expected.splitlines()]:
        raise Refused("REJECT_INVALID_PLATFORM_POLICY")
    return {"ipv4_default_deny": True, "ipv6_default_deny": True,
            "loopback": "lo0" if platform == "darwin" else "lo"}


def _read(argv):
    return subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, text=True, check=True,
                          timeout=5, env={"LC_ALL": "C", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin"}).stdout


def _linux(run):
    def rows(*args):
        result = json.loads(run(("ip", "-j", *args)))
        if not isinstance(result, list) or not all(isinstance(row, dict) for row in result):
            raise ValueError
        return result

    links = [row["ifname"] for row in rows("link", "show")]
    routes = []
    for family in ("-4", "-6"):
        for row in rows(family, "route", "show", "table", "all"):
            if "gateway" in row or "nexthops" in row:
                raise Refused("REJECT_EXTERNAL_ROUTE")
            routes.append({"destination": row["dst"], "interface": row["dev"]})
    dns = []
    for line in run(("cat", "/etc/resolv.conf")).splitlines():
        fields = line.split("#", 1)[0].split()
        if fields and fields[0] == "nameserver":
            dns.append(fields[1])
    return links, routes, dns


def _darwin(run):
    links = run(("ifconfig", "-l")).split()
    routes = []
    for family in ("inet", "inet6"):
        table = run(("netstat", "-rn", "-f", family)).splitlines()
        header = next(i for i, line in enumerate(table) if line.split()[:1] == ["Destination"])
        index = table[header].split().index("Netif")
        for line in table[header + 1:]:
            fields = line.split()
            if fields:
                dest = {"127": "127.0.0.0/8", "127/8": "127.0.0.0/8"}.get(fields[0], fields[0])
                routes.append({"destination": dest, "interface": fields[index]})
    dns = []
    for line in run(("scutil", "--dns")).splitlines():
        if line.strip().startswith("nameserver"):
            match = re.fullmatch(r"\s*nameserver\[\d+\]\s*:\s*(\S+)\s*", line)
            if not match:
                raise ValueError
            dns.append(match[1])
    return links, routes, dns


def inspect_platform(platform, *, runner=_read):
    """Return observed profile fields. Inspection failures cannot mean an empty route table."""
    if platform not in ("linux", "darwin"):
        raise Refused("REJECT_UNSUPPORTED_PLATFORM")
    try:
        links, routes, dns = (_linux if platform == "linux" else _darwin)(runner)
        if not links:
            raise ValueError
        return dict(platform=platform, interfaces=links, routes=routes, dns=dns)
    except (OSError, subprocess.SubprocessError, ValueError, TypeError, KeyError, IndexError, StopIteration):
        raise Refused("REJECT_INSPECTION_FAILED") from None
