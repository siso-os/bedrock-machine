"""Validate a complete local-only runtime snapshot without resolving a name."""
from ipaddress import ip_address, ip_network
from urllib.parse import urlsplit

from ..release_receiver.errors import Refused

ENDPOINTS = ("model", "telemetry", "update", "crash_upload")
FIELDS = {"platform", "interfaces", "routes", "dns", "doh", "dot", "ipv6_default_deny",
          "guest_forwarding", "proxy", "vpn", "relay", "ice_servers", "network_required", *ENDPOINTS}


def loopback(value):
    try:
        return isinstance(value, str) and "%" not in value and ip_address(value).is_loopback
    except ValueError:
        return False


def local_url(value, schemes):
    if not isinstance(value, str) or any(ord(c) <= 32 or c == "\\" for c in value):
        return False
    try:
        url = urlsplit(value)
        if url.scheme not in schemes or not loopback(url.hostname) or url.port == 0:
            return False
        host = f"[{url.hostname}]" if ":" in url.hostname else url.hostname
        return url.netloc == (host if url.port is None else f"{host}:{url.port}")
    except ValueError:
        return False


def local_route(route, interface):
    if not isinstance(route, dict) or set(route) != {"destination", "interface"}:
        return False
    destination = route["destination"]
    try:
        return (route["interface"] == interface and isinstance(destination, str)
                and ip_network(destination, strict=False).is_loopback)
    except ValueError:
        return False


def validate_profile(profile):
    """Empty lists mean disabled. Missing observations cannot stand in for them."""
    if not isinstance(profile, dict) or profile.get("platform") not in ("linux", "darwin"):
        raise Refused("REJECT_INVALID_PROFILE")
    if profile.get("ipv6_default_deny") is not True:
        raise Refused("REJECT_MISSING_IPV6_CONTROL")
    if set(profile) != FIELDS:
        raise Refused("REJECT_INVALID_PROFILE")
    for field, valid in (("dns", loopback), ("doh", lambda url: local_url(url, {"https"})),
                         ("dot", lambda url: local_url(url, {"tls"}))):
        if not isinstance(profile[field], list) or not all(map(valid, profile[field])):
            raise Refused("REJECT_PUBLIC_DNS")
    interface = "lo0" if profile["platform"] == "darwin" else "lo"
    links, routes = profile["interfaces"], profile["routes"]
    if (not isinstance(links, list) or interface not in links or not all(isinstance(s, str) and s for s in links)
            or not isinstance(routes, list) or not all(local_route(r, interface) for r in routes)):
        raise Refused("REJECT_EXTERNAL_ROUTE")
    if profile["guest_forwarding"] is not False:
        raise Refused("REJECT_GUEST_BRIDGE")
    if (any(profile[name] is not False for name in ("proxy", "vpn", "relay"))
            or any(name.startswith(("tun", "utun", "tap", "wg", "ppp", "ipsec")) for name in links)):
        raise Refused("REJECT_UNAPPROVED_PROXY_OR_VPN")
    if profile["ice_servers"] != []:
        raise Refused("REJECT_PUBLIC_ICE")
    for name in ENDPOINTS:
        urls = profile[name]
        if not isinstance(urls, list) or not all(local_url(url, {"http", "https", "ws", "wss"}) for url in urls):
            raise Refused("REJECT_REMOTE_ENDPOINT")
    if profile["network_required"] is not False:
        raise Refused("REJECT_NETWORK_REQUIRED")
