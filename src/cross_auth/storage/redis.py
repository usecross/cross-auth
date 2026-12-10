from __future__ import annotations

import inspect
from typing import TYPE_CHECKING, Any, Self

if TYPE_CHECKING:
    from redis import Redis

RedisValue = bytes | str | None


# A new counter gets its expiry; one with a TTL of 0 or less has already
# expired, so it is not kept. A live counter keeps the expiry it has.
_INCREMENT_SCRIPT = """
local count = redis.call('INCR', KEYS[1])
if count == 1 then
    if tonumber(ARGV[1]) > 0 then
        redis.call('EXPIRE', KEYS[1], ARGV[1])
    else
        redis.call('DEL', KEYS[1])
    end
end
return count
"""


def _decode(value: RedisValue) -> str | None:
    """Normalize a redis response to ``str | None``.

    Default clients return ``bytes``; clients created with
    ``decode_responses=True`` already return ``str``.
    """
    if value is None:
        return None
    if isinstance(value, bytes):
        return value.decode()
    return value


class RedisStorage:
    """Store transient auth data (OAuth, PKCE, verification, reset) in Redis.

    Create and own a client from a Redis URL::

        from cross_auth.storage.redis import RedisStorage

        storage = RedisStorage.from_url("redis://localhost:6379")

    Call ``close()`` during application shutdown to release that client's
    connection pool. Alternatively, pass an existing redis client::

        import redis
        from cross_auth.storage.redis import RedisStorage

        storage = RedisStorage(redis.Redis.from_url("redis://localhost:6379"))

    Requires a synchronous client (not ``redis.asyncio.Redis`` — every method
    would silently return an unawaited coroutine instead of doing anything)
    and a Redis server >= 6.2 (``pop`` uses the ``GETDEL`` command).

    An injected client remains owned by its caller, so ``close()`` leaves it
    open. The client is fixed at construction. To point tests elsewhere,
    construct a new ``RedisStorage`` with a different client rather than
    patching the settings the client was built from.
    """

    def __init__(self, client: Redis):
        # A synchronous client's `get` returns a value directly; an async
        # client's does too (it just hands back the coroutine created by its
        # own async execute_command), so `get` itself doesn't look like a
        # coroutine function. Check execute_command as well, since that one
        # is genuinely `async def` on an async client.
        if inspect.iscoroutinefunction(client.get) or inspect.iscoroutinefunction(
            client.execute_command
        ):
            raise TypeError(
                f"{type(self).__name__} requires a synchronous Redis client "
                f"(e.g. redis.Redis), not an async one like "
                f"{type(client).__name__!r} — every method would return an "
                f"unawaited coroutine instead of a value."
            )
        self._client = client
        self._owns_client = False

    @classmethod
    def from_url(cls, url: str, **kwargs: Any) -> Self:
        """Create storage that owns a synchronous redis-py client.

        ``kwargs`` are passed to ``redis.Redis.from_url``. Call ``close()``
        during application shutdown to release its connection pool.
        """
        from redis import Redis

        storage = cls(Redis.from_url(url, **kwargs))
        storage._owns_client = True
        return storage

    def close(self) -> None:
        """Close the client created by ``from_url``.

        Clients passed to the constructor remain owned by their caller and
        are not closed.
        """
        if self._owns_client:
            self._client.close()

    @property
    def client(self) -> Redis:
        """The underlying redis-py client for app-specific Redis commands."""
        return self._client

    def set(self, key: str, value: str, ttl: int | None = None) -> None:
        if ttl is not None and ttl <= 0:
            # Already expired; Redis rejects EX <= 0 with an error.
            self._client.delete(key)
            return
        self._client.set(key, value, ex=ttl)

    def get(self, key: str) -> str | None:
        return _decode(self._client.get(key))

    def delete(self, key: str) -> None:
        self._client.delete(key)

    def pop(self, key: str) -> str | None:
        """Atomically get and delete a key. Returns ``None`` if it is missing.

        Uses Redis ``GETDEL``, available on server 6.2 and newer.
        """
        return _decode(self._client.getdel(key))

    def increment(self, key: str, ttl: int) -> int:
        """Atomically add one to a counter and return the new count.

        A script runs ``INCR`` and gives a new counter its expiry, so no
        counter is left without one. Being one command on one key, it also
        works on Redis Cluster, which refuses ``MULTI`` pipelines.
        """
        return int(self._client.eval(_INCREMENT_SCRIPT, 1, key, ttl))
