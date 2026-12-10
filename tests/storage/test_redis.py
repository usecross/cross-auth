import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from typing import cast
from unittest.mock import Mock

import pytest
from redis import Redis

from cross_auth.storage.redis import RedisStorage

RedisValue = bytes | str | None


class FakeRedis:
    """Minimal redis-py-like client backed by a dict.

    ``decode_responses`` mirrors the real client: when False (default) reads
    return ``bytes``; when True they return ``str``.
    """

    def __init__(self, *, decode_responses: bool = False):
        self.data: dict[str, bytes] = {}
        self.decode_responses = decode_responses
        self.closed = False

    def _encode(self, value: str) -> bytes:
        return value.encode()

    def _read(self, raw: bytes | None) -> RedisValue:
        if raw is None:
            return None
        return raw.decode() if self.decode_responses else raw

    def set(self, name: str, value: str, ex: int | None = None) -> None:
        self.data[name] = self._encode(value)
        self.last_ex = ex

    def eval(self, script: str, numkeys: int, key: str, ttl: int) -> int:
        """Run the increment script: INCR, and EXPIRE on the first count."""
        assert "INCR" in script and numkeys == 1
        count = int(self.data.get(key, b"0")) + 1
        self.data[key] = self._encode(str(count))
        if count == 1:
            if ttl > 0:
                self.last_ex = ttl
            else:
                del self.data[key]
        return count

    def get(self, name: str) -> RedisValue:
        return self._read(self.data.get(name))

    def getdel(self, name: str) -> RedisValue:
        value = self.get(name)
        self.delete(name)
        return value

    def delete(self, *names: str) -> int:
        removed = 0
        for name in names:
            if name in self.data:
                del self.data[name]
                removed += 1
        return removed

    def execute_command(self, *args: object, **options: object) -> object:
        # Inspected to reject async clients; storage never sends raw commands.
        raise NotImplementedError

    def close(self) -> None:
        self.closed = True


def _typed(client: FakeRedis) -> Redis:
    return cast(Redis, client)


def test_set_passes_value_and_ttl():
    client = FakeRedis()
    storage = RedisStorage(_typed(client))

    storage.set("k", "v", ttl=42)

    assert client.get("k") == b"v"
    assert client.last_ex == 42


def test_set_without_ttl():
    client = FakeRedis()
    storage = RedisStorage(_typed(client))

    storage.set("k", "v")

    assert client.last_ex is None


def test_set_with_non_positive_ttl_deletes_the_key():
    # Redis rejects EX <= 0; an already-expired value must just not exist.
    client = FakeRedis()
    storage = RedisStorage(_typed(client))
    storage.set("k", "v")

    storage.set("k", "v2", ttl=0)
    assert storage.get("k") is None

    storage.set("other", "v", ttl=-5)
    assert storage.get("other") is None


def test_get_decodes_bytes():
    client = FakeRedis(decode_responses=False)
    storage = RedisStorage(_typed(client))
    storage.set("k", "v")

    assert storage.get("k") == "v"


def test_get_handles_already_decoded_str():
    client = FakeRedis(decode_responses=True)
    storage = RedisStorage(_typed(client))
    storage.set("k", "v")

    assert storage.get("k") == "v"


def test_get_missing_returns_none():
    storage = RedisStorage(_typed(FakeRedis()))

    assert storage.get("missing") is None


def test_delete():
    client = FakeRedis()
    storage = RedisStorage(_typed(client))
    storage.set("k", "v")

    storage.delete("k")

    assert storage.get("k") is None


def test_pop_uses_getdel():
    client = FakeRedis()
    storage = RedisStorage(_typed(client))
    storage.set("k", "v")

    assert storage.pop("k") == "v"
    assert storage.get("k") is None


def test_pop_missing_returns_none():
    storage = RedisStorage(_typed(FakeRedis()))

    assert storage.pop("missing") is None


def test_pop_handles_already_decoded_str():
    client = FakeRedis(decode_responses=True)
    storage = RedisStorage(_typed(client))
    storage.set("k", "v")

    assert storage.pop("k") == "v"
    assert storage.get("k") is None


def test_constructor_rejects_async_client():
    # An async client (e.g. redis.asyncio.Redis) would make every method
    # return an unawaited coroutine instead of doing anything — set() would
    # silently store nothing.
    class AsyncRedis:
        async def get(self, name: str) -> RedisValue:
            return None

    with pytest.raises(TypeError, match="synchronous"):
        RedisStorage(cast(Redis, AsyncRedis()))


def test_from_url_creates_owned_client(monkeypatch: pytest.MonkeyPatch):
    client = _typed(FakeRedis())
    from_url = Mock(return_value=client)
    monkeypatch.setattr(Redis, "from_url", from_url)

    storage = RedisStorage.from_url("redis://localhost:6379/1", decode_responses=True)
    storage.close()

    from_url.assert_called_once_with("redis://localhost:6379/1", decode_responses=True)
    assert cast(FakeRedis, client).closed is True


def test_close_leaves_injected_client_open():
    fake_client = FakeRedis()
    client = _typed(fake_client)

    RedisStorage(client).close()

    assert fake_client.closed is False


def test_client_exposes_underlying_client():
    client = _typed(FakeRedis())

    assert RedisStorage(client).client is client


def test_increment_counts_from_one_and_sets_the_expiry_once():
    client = FakeRedis()
    storage = RedisStorage(_typed(client))

    assert storage.increment("attempts", ttl=60) == 1
    assert client.last_ex == 60
    assert storage.increment("attempts", ttl=30) == 2
    # The counter keeps the expiry it was created with.
    assert client.last_ex == 60


def test_a_non_positive_ttl_keeps_no_new_counter_but_counts_a_live_one():
    client = FakeRedis()
    storage = RedisStorage(_typed(client))

    assert storage.increment("new", ttl=0) == 1
    assert storage.get("new") is None

    storage.increment("live", ttl=60)
    assert storage.increment("live", ttl=0) == 2


def test_concurrent_increments_on_a_real_server_count_every_attempt(redis_client):
    storage = RedisStorage(redis_client)
    key = f"attempts:{uuid.uuid4()}"

    with ThreadPoolExecutor(max_workers=8) as pool:
        counts = list(pool.map(lambda _: storage.increment(key, ttl=60), range(40)))

    assert sorted(counts) == list(range(1, 41))
    assert 0 < redis_client.ttl(key) <= 60


def test_a_counter_on_a_real_server_starts_over_once_expired(redis_client):
    storage = RedisStorage(redis_client)
    key = f"attempts:{uuid.uuid4()}"
    assert [storage.increment(key, ttl=1) for _ in range(2)] == [1, 2]

    time.sleep(1.2)

    assert storage.increment(key, ttl=1) == 1


def test_counting_on_a_real_server_keeps_the_first_expiry(redis_client):
    storage = RedisStorage(redis_client)
    key = f"attempts:{uuid.uuid4()}"
    storage.increment(key, ttl=60)

    # A sliding window would move the expiry to the longer TTL.
    assert storage.increment(key, ttl=600) == 2
    assert 0 < redis_client.ttl(key) <= 60

    new = f"attempts:{uuid.uuid4()}"
    assert storage.increment(new, ttl=0) == 1
    assert redis_client.exists(new) == 0
