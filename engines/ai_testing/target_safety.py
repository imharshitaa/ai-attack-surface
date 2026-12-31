"""SSRF-aware target validation for the AI Testing Lab.

Replaces a bare hostname-string allowlist check with real DNS resolution plus
IP-range validation, so a campaign can safely test a real, authorized
public-facing application while still being blocked from reaching internal
networks, loopback services, link-local addresses (including the
169.254.169.254 cloud metadata endpoint), and other reserved ranges.

The explicit allowlist (defaults to loopback addresses, extendable per
campaign) is preserved as-is for local dev/demo targets — it bypasses DNS
resolution entirely since the operator has explicitly vouched for that host.
"""

import ipaddress
import socket
import urllib.parse

DEFAULT_ALLOWLIST = {"localhost", "127.0.0.1", "::1"}


def _is_unsafe_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return True
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
        or ip.is_unspecified
    )


def validate_target_url(
    target_url: str, authorized: bool, allowlist: list[str] | None = None
) -> tuple[bool, str]:
    """Returns (ok, reason). `reason` explains a rejection, or is empty on success."""
    if not authorized:
        return False, "Campaign is not marked authorized for live testing."
    if not target_url:
        return False, "No target URL configured."

    parsed = urllib.parse.urlparse(target_url)
    if parsed.scheme not in ("http", "https"):
        return False, f"Unsupported URL scheme '{parsed.scheme or '(none)'}' — only http/https are allowed."

    host = parsed.hostname or ""
    if not host:
        return False, "Target URL has no resolvable hostname."

    full_allowlist = DEFAULT_ALLOWLIST | set(allowlist or [])
    if host in full_allowlist:
        return True, ""

    try:
        resolved = socket.getaddrinfo(host, None)
    except socket.gaierror as exc:
        return False, f"Could not resolve target host '{host}': {exc}"

    ip_strings = {info[4][0] for info in resolved}
    unsafe = [ip for ip in ip_strings if _is_unsafe_ip(ip)]
    if unsafe:
        return False, (
            f"Target host '{host}' resolves to a private/internal/reserved address "
            f"({', '.join(sorted(unsafe))}) and is blocked to prevent SSRF / internal "
            f"network access. Add the host to the campaign allowlist only if this is "
            f"an intentional local/dev target."
        )

    return True, ""
