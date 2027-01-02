import threading
from collections import Counter, deque

import pytest

from navigator_auth.backends import jwksutils

DISCOVERY_URL = "https://issuer.example/.well-known/openid-configuration"
JWKS_URL = "https://issuer.example/keys"
OTHER_JWKS_URL = "https://other.example/keys"


class _Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


class _Response:
    def __init__(self, payload, *, error=None, status_code=200):
        self.payload = payload
        self.error = error
        self.status_code = status_code

    def raise_for_status(self):
        if self.error is not None:
            raise self.error

    def json(self):
        return self.payload


@pytest.fixture
def clock(monkeypatch):
    current = _Clock()
    monkeypatch.setattr(jwksutils, "_now", current)
    monkeypatch.setattr(jwksutils, "JWKS_CACHE_TTL", 10)
    monkeypatch.setattr(jwksutils, "JWKS_KID_REFRESH_MIN_SECONDS", 5)
    jwksutils.clear_jwks_cache()
    yield current
    jwksutils.clear_jwks_cache()


def test_jwks_ttl_and_kid_refresh(clock, monkeypatch):
    responses = {
        DISCOVERY_URL: deque([_Response({"jwks_uri": JWKS_URL}) for _ in range(5)]),
        JWKS_URL: deque(
            [
                _Response({"keys": [{"kid": "old"}]}),
                _Response({"keys": [{"kid": "old"}, {"kid": "rolled"}]}),
                _Response({"keys": [{"kid": "rolled"}]}),
                _Response({"keys": []}),
                _Response({"keys": [{"kid": "rolled"}]}),
                _Response(None, error=ConnectionError("provider down"), status_code=503),
                _Response(None, error=ConnectionError("provider down"), status_code=503),
                _Response({"keys": [{"kid": "after-clear"}]}),
            ]
        ),
        OTHER_JWKS_URL: deque(
            [
                _Response({"keys": [{"kid": "other-old"}]}),
                _Response({"keys": [{"kid": "other-new"}]}),
            ]
        ),
    }
    calls = Counter()

    def fake_get(url, *, timeout):
        assert timeout == jwksutils._REQUEST_TIMEOUT
        calls[url] += 1
        return responses[url].popleft()

    monkeypatch.setattr(jwksutils.requests, "get", fake_get)

    assert jwksutils.get_jwk("old", discovery_url=DISCOVERY_URL)["kid"] == "old"
    assert calls == {DISCOVERY_URL: 1, JWKS_URL: 1}
    assert jwksutils.get_jwk("old", discovery_url=DISCOVERY_URL)["kid"] == "old"
    assert calls == {DISCOVERY_URL: 1, JWKS_URL: 1}

    assert jwksutils.get_jwk("rolled", discovery_url=DISCOVERY_URL)["kid"] == "rolled"
    assert calls[JWKS_URL] == 2
    with pytest.raises(jwksutils.InvalidToken, match="Unknown kid"):
        jwksutils.get_jwk("still-unknown", discovery_url=DISCOVERY_URL)
    assert calls[JWKS_URL] == 2

    assert jwksutils.get_jwk("other-old", jwks_url=OTHER_JWKS_URL)["kid"] == "other-old"
    assert jwksutils.get_jwk("other-new", jwks_url=OTHER_JWKS_URL)["kid"] == "other-new"
    assert calls[OTHER_JWKS_URL] == 2

    clock.t += 11
    with pytest.raises(jwksutils.InvalidToken, match="Unknown kid"):
        jwksutils.get_jwk("old", discovery_url=DISCOVERY_URL)
    assert calls[JWKS_URL] == 3
    assert jwksutils.get_jwk("rolled", discovery_url=DISCOVERY_URL)["kid"] == "rolled"

    clock.t += 11
    assert jwksutils.get_jwk("rolled", discovery_url=DISCOVERY_URL)["kid"] == "rolled"
    assert calls[JWKS_URL] == 4
    clock.t += 5
    assert jwksutils.get_jwk("rolled", discovery_url=DISCOVERY_URL)["kid"] == "rolled"
    assert calls[JWKS_URL] == 5

    clock.t += 11
    assert jwksutils.get_jwk("rolled", discovery_url=DISCOVERY_URL)["kid"] == "rolled"
    assert calls[JWKS_URL] == 6
    clock.t += 9
    with pytest.raises(jwksutils.JWKSUnavailable):
        jwksutils.get_jwk("rolled", discovery_url=DISCOVERY_URL)
    assert calls[JWKS_URL] == 7

    jwksutils.get_jwks.cache_clear()
    assert jwksutils.get_jwk("after-clear", jwks_url=JWKS_URL)["kid"] == "after-clear"
    assert calls[JWKS_URL] == 8
    assert len(jwksutils._documents) == 1
    jwksutils.clear_jwks_cache()
    assert not jwksutils._documents
    assert not jwksutils._next_forced
    assert not jwksutils._next_retry


def test_jwks_concurrent_refresh(clock, monkeypatch):
    calls = Counter()
    calls_guard = threading.Lock()
    started = threading.Event()
    release = threading.Event()
    failing = False

    def fake_get(url, *, timeout):
        nonlocal failing
        assert timeout == jwksutils._REQUEST_TIMEOUT
        with calls_guard:
            calls[url] += 1
        started.set()
        assert release.wait(timeout=2)
        if failing:
            raise ConnectionError("provider down")
        return _Response({"keys": [{"kid": "shared"}]})

    monkeypatch.setattr(jwksutils.requests, "get", fake_get)

    def run_wave(url):
        results = []
        errors = []
        result_guard = threading.Lock()
        ready = threading.Barrier(11)

        def fetch():
            ready.wait()
            try:
                result = jwksutils.get_jwks(jwks_url=url)
                with result_guard:
                    results.append(result)
            except Exception as err:
                with result_guard:
                    errors.append(err)

        threads = [threading.Thread(target=fetch) for _ in range(10)]
        for thread in threads:
            thread.start()
        ready.wait()
        assert started.wait(timeout=2)
        release.set()
        for thread in threads:
            thread.join(timeout=2)
            assert not thread.is_alive()
        return results, errors

    results, errors = run_wave(JWKS_URL)
    assert not errors
    assert len(results) == 10
    assert all(result == {"keys": [{"kid": "shared"}]} for result in results)
    assert calls[JWKS_URL] == 1

    jwksutils.clear_jwks_cache()
    started.clear()
    release.clear()
    failing = True
    results, errors = run_wave(OTHER_JWKS_URL)
    assert not results
    assert len(errors) == 10
    assert all(isinstance(error, jwksutils.JWKSUnavailable) for error in errors)
    assert calls[OTHER_JWKS_URL] == 1


def test_jwks_empty_object_preserves_cached_document(clock, monkeypatch):
    """An empty key object must not evict the last usable document."""
    key = {"kid": "known"}
    documents = iter([{"keys": [key]}, {"keys": [{}]}])
    monkeypatch.setattr(jwksutils.requests, "get", lambda url, timeout: _Response(next(documents)))
    assert jwksutils.get_jwk("known", jwks_url=JWKS_URL) == key
    clock.t += jwksutils.JWKS_CACHE_TTL + 1
    assert jwksutils.get_jwk("known", jwks_url=JWKS_URL) == key


def test_get_jwk_skips_encryption_key_with_same_kid(clock, monkeypatch):
    enc = {"kid": "k", "use": "enc"}
    sig = {"kid": "k", "use": "sig"}
    keys = [enc, sig]
    monkeypatch.setattr(jwksutils.requests, "get", lambda url, *, timeout: _Response({"keys": keys}))

    assert jwksutils.get_jwk("k", jwks_url=JWKS_URL) == sig

    jwksutils.clear_jwks_cache()
    keys = [enc]
    with pytest.raises(jwksutils.InvalidToken, match="Unknown kid"):
        jwksutils.get_jwk("k", jwks_url=JWKS_URL)
    # A lookup against the warm cache also rejects the encryption key after refresh.
    with pytest.raises(jwksutils.InvalidToken, match="Unknown kid"):
        jwksutils.get_jwk("k", jwks_url=JWKS_URL)
