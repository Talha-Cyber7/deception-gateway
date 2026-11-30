"""Who is calling? Traps follow the strongest identity available.

Order: verified OAuth subject > bearer token > API key > MCP session > client IP.
The 2026-07-28 MCP spec removed Mcp-Session-Id, so without credentials the
caller can only be told apart by IP - which is shared behind NAT and load
balancers. Put the gateway behind auth for reliable trapping.
"""
from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import logging
import time
from collections import OrderedDict
from dataclasses import dataclass

from starlette.requests import Request

from .config import IdentitySettings, JWTSettings

log = logging.getLogger("gateway")


@dataclass(frozen=True)
class Caller:
    key: str     # stable key that traps and counters are stored under
    kind: str    # oauth | token | api_key | session | ip
    label: str   # display only, never trusted
    ip: str
    session_id: str | None = None


def digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", "surrogateescape")).hexdigest()[:16]


def session_key(session_id: str) -> str:
    return f"session:{digest(session_id)}"


class JWTVerifier:
    """Verifies bearer JWTs against a JWKS so a trap survives token refreshes."""

    def __init__(self, settings: JWTSettings):
        try:
            import jwt
        except ImportError:
            raise SystemExit("identity.jwt.jwks_url is set but PyJWT is missing: pip install 'pyjwt[crypto]'") from None
        self._jwt = jwt
        self._settings = settings
        self._jwks = jwt.PyJWKClient(settings.jwks_url, cache_keys=True, lifespan=300)
        self._cache: OrderedDict[str, tuple[float, dict]] = OrderedDict()

    def _verify_blocking(self, token: str) -> dict | None:
        try:
            signing_key = self._jwks.get_signing_key_from_jwt(token)
            return self._jwt.decode(
                token,
                signing_key.key,
                algorithms=self._settings.algorithms,
                audience=self._settings.audience or None,
                issuer=self._settings.issuer or None,
                options={"verify_aud": bool(self._settings.audience), "require": ["sub", "exp"]},
            )
        except Exception as exc:
            log.debug("JWT verification failed: %s", exc)
            return None

    async def verify(self, token: str) -> dict | None:
        key = digest(token)
        cached = self._cache.get(key)
        if cached and cached[0] > time.time():
            self._cache.move_to_end(key)
            return cached[1]
        claims = await asyncio.to_thread(self._verify_blocking, token)
        if claims:
            self._cache[key] = (float(claims["exp"]), claims)
            while len(self._cache) > 10_000:
                self._cache.popitem(last=False)
        return claims


class IdentityResolver:
    def __init__(self, settings: IdentitySettings):
        self._proxies = [ipaddress.ip_network(cidr, strict=False) for cidr in settings.trusted_proxies]
        self._api_key_headers = [header.lower() for header in settings.api_key_headers]
        self._jwt = JWTVerifier(settings.jwt) if settings.jwt.jwks_url else None

    def _trusted(self, address: str) -> bool:
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            return False
        return any(ip in network for network in self._proxies)

    def client_ip(self, request: Request) -> str:
        peer = request.client.host if request.client else "unknown"
        if not self._proxies or not self._trusted(peer):
            return peer
        hops = [hop.strip() for value in request.headers.getlist("x-forwarded-for") for hop in value.split(",") if hop.strip()]
        for hop in reversed(hops):
            if not self._trusted(hop):
                return hop
        return hops[0] if hops else peer

    async def resolve(self, request: Request) -> Caller:
        ip = self.client_ip(request)
        session_id = request.headers.get("mcp-session-id")
        auth = request.headers.get("authorization", "")
        if auth[:7].lower() == "bearer " and auth[7:].strip():
            token = auth[7:].strip()
            if self._jwt and (claims := await self._jwt.verify(token)):
                subject = f"{claims.get('iss', '')}|{claims['sub']}"
                return Caller(f"oauth:{digest(subject)}", "oauth", f"user {str(claims['sub'])[:64]}", ip, session_id)
            return Caller(f"token:{digest(token)}", "token", f"bearer token …{digest(token)[:6]}", ip, session_id)
        for header in self._api_key_headers:
            if value := request.headers.get(header):
                return Caller(f"key:{digest(value)}", "api_key", f"{header} …{digest(value)[:6]}", ip, session_id)
        if session_id:
            return Caller(session_key(session_id), "session", f"session {session_id[:8]}…", ip, session_id)
        return Caller(f"ip:{ip}", "ip", f"ip {ip}", ip)
