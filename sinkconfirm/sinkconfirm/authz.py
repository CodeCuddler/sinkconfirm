"""
authz.py -- authorization scoping.  Baked in, not optional.

The confirmer only drives targets on an explicit allowlist.  Anything else -- any
host that is not loopback or an explicitly allowlisted authorized test instance --
is refused before a single request leaves the tool.  This is defensive
confirmation tooling for systems you own or are authorized to test.
"""
from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlparse

# Default allowlist: loopback only.  Operators add authorized instances explicitly.
DEFAULT_ALLOWED_HOSTS = {"localhost", "127.0.0.1", "::1"}


class AuthorizationError(Exception):
    pass


class Allowlist:
    def __init__(self, hosts: set[str] | None = None, allow_private: bool = True):
        self.hosts = set(hosts) if hosts else set(DEFAULT_ALLOWED_HOSTS)
        # allow_private governs whether RFC1918 / loopback resolution is accepted;
        # public IPs are refused unless their host string is explicitly allowlisted.
        self.allow_private = allow_private

    def check(self, url: str) -> str:
        p = urlparse(url)
        host = p.hostname or ""
        if host in self.hosts:
            return url
        # Resolve and require loopback/private, AND the literal host be allowlisted.
        try:
            infos = socket.getaddrinfo(host, None)
        except socket.gaierror as e:
            raise AuthorizationError(f"cannot resolve {host!r}: {e}") from e
        for *_, sockaddr in infos:
            ip = ipaddress.ip_address(sockaddr[0])
            if not (ip.is_loopback or (self.allow_private and ip.is_private)):
                raise AuthorizationError(
                    f"refusing target {host!r} ({ip}): not loopback/allowlisted. "
                    f"Add it explicitly to the allowlist to authorize."
                )
        if host not in self.hosts:
            raise AuthorizationError(
                f"refusing target {host!r}: resolves to a private address but the host "
                f"string is not on the allowlist {sorted(self.hosts)}."
            )
        return url
