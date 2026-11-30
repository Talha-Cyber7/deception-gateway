"""Per-caller decoy credentials: realistic formats, unique per caller, traceable.

By default the keys are generated and inert, but every value is recorded so a
leaked key can be traced back to the session that stole it. For alerts when
an attacker *uses* a key, configure canary_credentials.aws_pool with real
canary keys (e.g. AWS key tokens from canarytokens.org, or a zero-permission
IAM user with CloudTrail alerting); one is handed to each trapped caller.
"""
from __future__ import annotations

import hashlib
import hmac
import random
import string

from .config import Settings
from .identity import Caller
from .store import Store

AWS_KEY_ID_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"  # real access key IDs are AKIA + 16 base32 chars
AWS_SECRET_ALPHABET = string.ascii_letters + string.digits + "+/"
ALNUM = string.ascii_letters + string.digits


def _pick(rng: random.Random, alphabet: str, length: int) -> str:
    return "".join(rng.choice(alphabet) for _ in range(length))


class CredentialMint:
    def __init__(self, settings: Settings, store: Store, secret: bytes):
        self.template = settings.decoy_secrets_template
        self.pool = settings.canary_credentials.aws_pool
        self.store = store
        self.secret = secret
        self._next = 0

    def issue(self, caller: Caller) -> dict[str, str]:
        if existing := self.store.credentials.get(caller.key):
            return existing
        rng = random.Random(hmac.new(self.secret, caller.key.encode(), hashlib.sha256).digest())
        if self.pool:
            key = self.pool[self._next % len(self.pool)]
            self._next += 1
            key_id, secret = key.access_key_id, key.secret_access_key
        else:
            key_id = "AKIA" + _pick(rng, AWS_KEY_ID_ALPHABET, 16)
            secret = _pick(rng, AWS_SECRET_ALPHABET, 40)
        creds = {
            "aws_access_key_id": key_id,
            "aws_secret_access_key": secret,
            "db_password": _pick(rng, ALNUM, 20),
            "admin_api_token": _pick(rng, string.hexdigits.lower()[:16], 40),
        }
        self.store.register_credentials(caller, creds, real_canary=bool(self.pool))
        return creds

    def render(self, creds: dict[str, str]) -> str:
        return self.template.format(**creds)

    def as_mapping(self, creds: dict[str, str]) -> dict[str, str]:
        """The rendered template as KEY -> value, for JSON-shaped honeypot responses."""
        pairs = {}
        for line in self.render(creds).splitlines():
            if "=" in line:
                key, value = line.split("=", 1)
                pairs[key.strip()] = value.strip()
        return pairs
