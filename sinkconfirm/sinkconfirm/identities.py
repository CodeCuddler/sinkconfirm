"""
identities.py -- Stage 3: give the confirmer an identity.

Many sinks only render in a privileged view (an admin user list, an admin feedback
table). An anonymous oracle can never OBSERVE those, so they are stuck at INCONCLUSIVE.
This provides a small auth matrix and, crucially, the browser `pre` hook that installs a
session token before navigating -- so the oracle renders the page AS that identity.

Identities are obtained with authorized, seeded / self-registered credentials against the
allowlisted target only. No credential brute force.
"""
from __future__ import annotations

import time


class Identity:
    def __init__(self, name: str, token: str | None, meta: dict | None = None):
        self.name = name
        self.token = token
        self.meta = meta or {}

    def browser_pre(self):
        """Return a pre(pg) that logs the browser in as this identity, or None."""
        if not self.token:
            return None
        tok = self.token
        def pre(pg):
            try:
                pg.evaluate("t => localStorage.setItem('token', t)", tok)
            except Exception:
                pass
        return pre


class IdentityProvider:
    def __init__(self, api):
        self.api = api
        self._cache: dict[str, Identity] = {}

    def anonymous(self) -> Identity:
        return Identity("anonymous", None)

    def fresh_user(self) -> Identity:
        email = f"s3u{int(time.time()*1000)%10_000_000}@test.local"; pw = "Passw0rd!23"
        self.api.register(email, pw)
        _, tok = self.api.login(email, pw)
        return Identity("user", tok, {"email": email})

    def admin(self, email="admin@juice-sh.op", password="admin123") -> Identity:
        if "admin" in self._cache:
            return self._cache["admin"]
        _, tok = self.api.login(email, password)
        ident = Identity("admin", tok, {"email": email, "authorized_seed": True})
        self._cache["admin"] = ident
        return ident
