"""TrocToken age limit: the ``iat`` claim and ``TROCTOKEN_MAX_AGE``."""
import json
import time

import pytest
from Crypto.Cipher import AES
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from navigator_auth import conf
from navigator_auth.backends.troc import TrocToken
from navigator_auth.exceptions import AuthExpired, ConfigError, InvalidAuth
from navigator_auth.libs.cipher import Cipher
from navigator_auth.libs.token_age import check_issued_at
from navigator_auth.libs.troc_keys import TrocKeyRing, _b64url_decode, _b64url_encode
from navigator_auth.libs.troctoken import TrocTokenCodec
import navigator_auth.libs.troctoken as troctoken

DAY = 86400
NOW = 1_800_000_000.0
KEY = "partner-key-for-troctoken-tests-0123456789"


class TestCheckIssuedAt:
    def test_fresh_token_passes(self):
        assert check_issued_at({"iat": NOW - 10}, 30 * DAY, now=NOW) == NOW - 10

    def test_exactly_max_age_passes(self):
        assert check_issued_at({"iat": NOW - 30 * DAY}, 30 * DAY, now=NOW)

    def test_older_than_max_age_expired(self):
        with pytest.raises(AuthExpired):
            check_issued_at({"iat": NOW - 30 * DAY - 1}, 30 * DAY, now=NOW)

    def test_missing_iat_expired(self):
        with pytest.raises(AuthExpired):
            check_issued_at({"email": "a@b.c"}, 30 * DAY, now=NOW)

    def test_null_iat_expired(self):
        with pytest.raises(AuthExpired):
            check_issued_at({"iat": None}, 30 * DAY, now=NOW)

    def test_numeric_string_accepted(self):
        assert check_issued_at({"iat": str(int(NOW))}, 30 * DAY, now=NOW) == NOW

    @pytest.mark.parametrize("bad", [True, "yesterday", "nan", "inf", [1], {"a": 1}])
    def test_malformed_iat_invalid(self, bad):
        with pytest.raises(InvalidAuth):
            check_issued_at({"iat": bad}, 30 * DAY, now=NOW)

    def test_future_within_leeway_passes(self):
        assert check_issued_at({"iat": NOW + 30}, 30 * DAY, now=NOW)

    def test_future_beyond_leeway_invalid(self):
        with pytest.raises(InvalidAuth):
            check_issued_at({"iat": NOW + 600}, 30 * DAY, now=NOW)

    def test_milliseconds_rejected_as_future(self):
        with pytest.raises(InvalidAuth):
            check_issued_at({"iat": NOW * 1000}, 30 * DAY, now=NOW)

    @pytest.mark.parametrize("payload", ["text", 5, None, ["iat"]])
    def test_non_object_payload_invalid(self, payload):
        with pytest.raises(InvalidAuth):
            check_issued_at(payload, 30 * DAY, now=NOW)


def test_default_max_age_is_300_seconds():
    assert conf.TROCTOKEN_MAX_AGE == 300


LOGIN_KEY = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
LOGIN_VECTOR = (
    "eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIiwidHlwIjoidHJvY3Rva2VuLXYyIiwia2lkIjoidGVzdC1sb2dpbi0xIn0."
    ".-eYFs-SjUbtKebRf.imIRThUHmFg9MHryzOHAOR9Xmsmn7Vy_b9XqLes3p5i1ql50ZXGAlL7FYYtoJxz56fbTgv4AETwv_a"
    "5QiBeChl7FzJD6HsJBx6faXCiDxNrk4nzUuIgAgE-bz4_4mwL902j1_aj_UMSEUYXtO7CJ4ulvXvaRCyXN3tth5lT4ev8mGo"
    "bhT1_k5tUVuEEze4B3D6I.wQ_BiPQAVTCNeQuBqzvNxg"
)
ACCESS_KEY = "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8"
ACCESS_VECTOR = (
    "eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIiwidHlwIjoidHJvY3Rva2VuLXYyIiwia2lkIjoidGVzdC1hY2Nlc3MtMSJ9"
    "..l3zKORlyEf7zEpTl.9tLkyz6PUViOmVklMWAyYyp1kkjwjhySMzetFqEwwRelbtR_GxptKXnbQSSt7UXN3AI9EEbTegysB"
    "dG_P6xpbT1XXV0B4AuT66dbqlLzZmeE9EBJ72WVj6-F9Ymy22cpFMCPKALs1oTcVX9VWetNNIguT7FkE-5Y2oTdRega5wVvx"
    "_zeukXubeyVeXj1opZ5vg.q1uu00dm5dIytmmxIN49_A"
)


def _keyring_document(*, retiring=False) -> str:
    access = {
        "kid": "test-access-1",
        "issuer": "partner-test",
        "purpose": "access",
        "state": "active",
        "key": ACCESS_KEY,
        "subjects": [42],
    }
    if retiring:
        access.update({"state": "retiring", "issue_cutoff": int(NOW), "accept_until": int(NOW) + 330})
    keys = [
        {
            "kid": "test-login-1",
            "issuer": "navigator-test",
            "purpose": "login",
            "state": "active",
            "key": LOGIN_KEY,
        },
        access,
    ]
    if retiring:
        keys.append(
            {
                "kid": "test-access-2",
                "issuer": "partner-test",
                "purpose": "access",
                "state": "active",
                "key": _b64url_encode(bytes([3]) * 32),
                "subjects": [42],
            }
        )
    return json.dumps({"audience": "navigator-auth-test", "local_issuer": "navigator-test", "keys": keys})


@pytest.fixture
def codec(monkeypatch):
    monkeypatch.setattr(conf, "TROCTOKEN_KEYRING", _keyring_document())
    monkeypatch.setattr(conf, "TROCTOKEN_ISSUE_BUDGET", 10)
    monkeypatch.setattr(troctoken.time, "time", lambda: NOW + 10)
    return TrocTokenCodec(TrocKeyRing.from_config(), 300)


def _access_claims(**overrides):
    claims = {
        "iss": "partner-test",
        "aud": "navigator-auth-test",
        "purpose": "access",
        "sub": "42",
        "iat": int(NOW),
        "exp": int(NOW) + 300,
        "jti": "AAECAwQFBgcICQoLDA0ODw",
        "firstName": "Ada",
        "lastName": "Lovelace",
        "timestamp": "now",
        "superuser": True,
        "groups": ["admin"],
    }
    claims.update(overrides)
    return claims


def _seal_access_claims(claims=None, *, raw=None, retiring=False):
    protected = ACCESS_VECTOR.split(".")[0]
    iv = bytes(range(12))
    plaintext = raw if raw is not None else json.dumps(claims or _access_claims(), separators=(",", ":")).encode()
    sealed = AESGCM(_b64url_decode(ACCESS_KEY)).encrypt(iv, plaintext, protected.encode("ascii"))
    return ".".join(
        (
            protected,
            "",
            _b64url_encode(iv),
            _b64url_encode(sealed[:-16]),
            _b64url_encode(sealed[-16:]),
        )
    )


def _assert_invalid(codec, token, *, purpose="access"):
    with pytest.raises(InvalidAuth) as exc_info:
        codec.open(token, purpose=purpose)
    assert str(exc_info.value) == "Invalid Token"


def _replace_segment(token, index, value):
    parts = token.split(".")
    parts[index] = value
    return ".".join(parts)


def test_troctoken_vectors_open_only_for_their_purpose(codec):
    login = codec.open(LOGIN_VECTOR, purpose="login")
    access = codec.open(ACCESS_VECTOR, purpose="access")
    assert login["iss"] == "navigator-test"
    assert login["sub"] == "42"
    assert access["iss"] == "partner-test"
    assert access["sub"] == "42"
    _assert_invalid(codec, LOGIN_VECTOR, purpose="access")
    _assert_invalid(codec, ACCESS_VECTOR, purpose="login")


def test_troctoken_issue_output_opens_with_pycryptodome(codec):
    token, exp = codec.issue_troc_login(42)
    protected, encrypted_key, iv, ciphertext, tag = token.split(".")
    cipher = AES.new(_b64url_decode(LOGIN_KEY), AES.MODE_GCM, nonce=_b64url_decode(iv))
    cipher.update(protected.encode("ascii"))
    plaintext = cipher.decrypt_and_verify(_b64url_decode(ciphertext), _b64url_decode(tag))
    claims = json.loads(plaintext)
    assert encrypted_key == ""
    assert claims["iss"] == "navigator-test"
    assert claims["purpose"] == "login"
    assert claims["sub"] == "42"
    assert claims["exp"] == exp


def test_troctoken_issues_fresh_iv_and_jti(codec):
    first, _ = codec.issue_troc_login(42)
    second, _ = codec.issue_troc_login(42)
    first_parts, second_parts = first.split("."), second.split(".")
    assert first_parts[1] == second_parts[1] == ""
    assert first_parts[2] != second_parts[2]
    first_claims = codec.open(first, purpose="login")
    second_claims = codec.open(second, purpose="login")
    assert first_claims["jti"] != second_claims["jti"]


@pytest.mark.parametrize("field", ["iat", "exp"])
def test_troctoken_rejects_oversized_integer_times(codec, field):
    _assert_invalid(codec, _seal_access_claims(_access_claims(**{field: 10**400})))


@pytest.mark.parametrize("max_age", [0, 301, 2_592_000])
def test_troctoken_rejects_invalid_max_age(codec, max_age):
    with pytest.raises(ConfigError):
        TrocTokenCodec(codec._ring, max_age)


def test_troctoken_rejects_framing_and_authenticated_part_mutations(codec):
    token = ACCESS_VECTOR
    tag = token.split(".")[-1]
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    last = alphabet.index(tag[-1])
    noncanonical_tag = alphabet[last & 0b110000 | 1]
    malformed_header = _b64url_encode(
        b'{"alg":"dir","enc":"A256GCM","typ":"troctoken-v2","kid":"test-access-1","kid":"test-access-1"}'
    )
    extra_header = _b64url_encode(
        b'{"alg":"dir","enc":"A256GCM","typ":"troctoken-v2","kid":"test-access-1","zip":"DEF"}'
    )
    missing_header = _b64url_encode(b'{"alg":"dir","enc":"A256GCM","kid":"test-access-1"}')
    cases = [
        "A" * 4097,
        ".".join(token.split(".")[:-1]),
        token + ".extra",
        _replace_segment(token, 2, token.split(".")[2] + "="),
        _replace_segment(token, 4, tag[:-1] + noncanonical_tag),
        token.upper(),
        _replace_segment(token, 0, malformed_header),
        _replace_segment(token, 0, extra_header),
        _replace_segment(token, 0, missing_header),
        _replace_segment(token, 0, token.split(".")[0][:-1] + "A"),
        _replace_segment(token, 2, _b64url_encode(bytes([1]) * 12)),
        _replace_segment(token, 3, _b64url_encode(bytes([1]) * 32)),
        _replace_segment(token, 4, _b64url_encode(bytes([1]) * 16)),
    ]
    for candidate in cases:
        _assert_invalid(codec, candidate)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("iss", "other-issuer"),
        ("aud", "other-audience"),
        ("purpose", "login"),
        ("sub", "0"),
        ("sub", "042"),
        ("sub", 42),
        ("sub", 2**63),
        ("sub", "43"),
        ("iat", True),
        ("iat", 1.0),
        ("iat", str(int(NOW))),
        ("exp", False),
        ("exp", float(int(NOW) + 300)),
        ("exp", str(int(NOW) + 300)),
        ("exp", int(NOW) + 10),
        ("exp", int(NOW) + 301),
        ("iat", int(NOW) + 41),
        ("jti", _b64url_encode(bytes(range(15)))),
    ],
)
def test_troctoken_rejects_invalid_claims(codec, field, value):
    _assert_invalid(codec, _seal_access_claims({**_access_claims(), field: value}))


def test_troctoken_rejects_duplicate_claim_members(codec):
    raw = (
        b'{"iss":"partner-test","aud":"navigator-auth-test","purpose":"access",'
        b'"sub":"42","sub":"43","iat":1800000000,"exp":1800000300,'
        b'"jti":"AAECAwQFBgcICQoLDA0ODw"}'
    )
    _assert_invalid(codec, _seal_access_claims(raw=raw))


def test_troctoken_rejects_retiring_key_issue_cutoff(monkeypatch):
    monkeypatch.setattr(conf, "TROCTOKEN_KEYRING", _keyring_document(retiring=True))
    monkeypatch.setattr(conf, "TROCTOKEN_ISSUE_BUDGET", 10)
    monkeypatch.setattr(troctoken.time, "time", lambda: NOW + 10)
    codec = TrocTokenCodec(TrocKeyRing.from_config(), 300)
    _assert_invalid(codec, _seal_access_claims({**_access_claims(), "iat": int(NOW) + 31, "exp": int(NOW) + 300}))


def test_troctoken_projects_only_protocol_and_safe_display_claims(codec, monkeypatch):
    monkeypatch.setattr(
        conf, "TROCTOKEN_ALLOWED_CLAIMS", frozenset({"firstName", "lastName", "timestamp", "superuser", "groups"})
    )
    claims = codec.open(_seal_access_claims(), purpose="access")
    assert set(claims) == {
        "iss",
        "aud",
        "purpose",
        "sub",
        "iat",
        "exp",
        "jti",
        "firstName",
        "lastName",
        "timestamp",
    }
    assert "superuser" not in claims
    assert "groups" not in claims


@pytest.fixture
def backend():
    """A TrocToken backend with a real RNC cipher and no application."""
    obj = TrocToken.__new__(TrocToken)
    obj.username_attribute = "email"
    obj.cypher = Cipher(KEY, type="RNC")
    return obj


def _mint(backend, **claims) -> str:
    return backend.cypher.encode(json.dumps(claims))


class TestBackendGetToken:
    @pytest.mark.asyncio
    async def test_fresh_token_accepted(self, backend):
        token = _mint(backend, email="user@example.com", iat=int(time.time()))
        data, username = await backend.get_token(token)
        assert username == "user@example.com"
        assert "iat" in data

    @pytest.mark.asyncio
    async def test_token_without_iat_expired(self, backend):
        token = _mint(backend, email="user@example.com")
        with pytest.raises(AuthExpired):
            await backend.get_token(token)

    @pytest.mark.asyncio
    async def test_old_token_expired(self, backend):
        token = _mint(backend, email="user@example.com", iat=int(time.time()) - 31 * DAY)
        with pytest.raises(AuthExpired):
            await backend.get_token(token)

    @pytest.mark.asyncio
    async def test_max_age_is_configurable(self, backend, monkeypatch):
        monkeypatch.setattr("navigator_auth.backends.troc.TROCTOKEN_MAX_AGE", 60)
        token = _mint(backend, email="user@example.com", iat=int(time.time()) - 120)
        with pytest.raises(AuthExpired):
            await backend.get_token(token)

    @pytest.mark.asyncio
    async def test_future_iat_invalid(self, backend):
        token = _mint(backend, email="user@example.com", iat=int(time.time()) + 3600)
        with pytest.raises(InvalidAuth):
            await backend.get_token(token)

    @pytest.mark.asyncio
    async def test_garbage_token_invalid(self, backend):
        with pytest.raises(InvalidAuth):
            await backend.get_token("deadbeef")
