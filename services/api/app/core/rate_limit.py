"""Shared fixed-window quotas for authentication and expensive scan requests."""
from dataclasses import dataclass
from functools import lru_cache
import hashlib
import json
import math
from typing import Annotated

from fastapi import Depends, HTTPException, Request
from redis import Redis
from redis.backoff import NoBackoff
from redis.exceptions import RedisError
from redis.retry import Retry

from app.core.config import settings
from app.core.security import TenantContext, require_organization_admin

# Check every quota and charge them together. Redis serializes each Lua execution.
# Repair counters without expiry to avoid a permanent denial after external changes.
_CONSUME = """
local window = tonumber(ARGV[1])
local retry = 0
for i, key in ipairs(KEYS) do
    local count = tonumber(redis.call('GET', key) or '0')
    local ttl = redis.call('PTTL', key)
    if ttl == -1 then
        redis.call('PEXPIRE', key, window)
        ttl = window
    end
    if count >= tonumber(ARGV[i+1]) then
        retry = math.max(retry, ttl, 1)
    end
end
if retry > 0 then
    return retry
end
for _, key in ipairs(KEYS) do
    if redis.call('INCR', key) == 1 then
        redis.call('PEXPIRE', key, window)
    end
end
return 0
"""


@dataclass(frozen=True)
class Bucket:
    kind: str
    subjects: tuple[str, ...]
    limit: int


class RateLimiter:
    def __init__(self, client: Redis, namespace: str, window_seconds: int):
        self.client = client
        self.namespace = namespace
        self.window_seconds = window_seconds

    def _key(self, bucket: Bucket) -> str:
        digest = hashlib.sha256(json.dumps(bucket.subjects, separators=(",", ":")).encode()).hexdigest()
        return f"{self.namespace}:{bucket.kind}:{digest}"

    def enforce(self, *buckets: Bucket) -> None:
        keys = [self._key(bucket) for bucket in buckets]
        try:
            wait_ms = int(self.client.eval(
                _CONSUME, len(keys), *keys, self.window_seconds * 1000,
                *(bucket.limit for bucket in buckets),
            ))
        except RedisError:
            # Protected writes fail closed. Never expose Redis addresses or raw errors.
            raise HTTPException(503, "Rate limit service unavailable. Try again shortly.",
                                headers={"Retry-After": "5"}) from None
        if wait_ms > 0:
            raise HTTPException(429, "Too many requests. Try again later.",
                                headers={"Retry-After": str(max(1, math.ceil(wait_ms / 1000)))})

    def login(self, email: str, peer: str) -> None:
        self.enforce(
            Bucket("login-ip", (peer,), settings.rate_limit_login_ip),
            Bucket("login-account", (email.strip().lower(),), settings.rate_limit_login_account),
        )

    def bootstrap(self, peer: str) -> None:
        self.enforce(Bucket("bootstrap-ip", (peer,), settings.rate_limit_bootstrap_ip))

    def scan(self, organization_id: str, user_id: str) -> None:
        self.enforce(Bucket("scan-user", (organization_id, user_id), settings.rate_limit_scan_user))


@lru_cache(maxsize=4)
def _redis_client(url: str) -> Redis:
    return Redis.from_url(
        url, socket_connect_timeout=0.5, socket_timeout=0.5,
        retry=Retry(NoBackoff(), 0),
    )


def get_rate_limiter() -> RateLimiter:
    return RateLimiter(_redis_client(settings.redis_url), settings.rate_limit_namespace,
                       settings.rate_limit_window_seconds)


def peer_address(request: Request) -> str:
    # Use the ASGI server's trusted client address, not a raw forwarding header.
    return request.client.host if request.client else "unknown"


def require_scan_budget(
    tenant: Annotated[TenantContext, Depends(require_organization_admin)],
    limiter: Annotated[RateLimiter, Depends(get_rate_limiter)],
) -> TenantContext:
    limiter.scan(tenant.organization.id, tenant.user.id)
    return tenant
