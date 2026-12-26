"""JavaScript login clients (ES module and Postman script) against the Python implementation."""

import json
import shutil
import subprocess
from pathlib import Path

import pytest
import pytest_asyncio

from navigator_auth.libs.credential_envelope import CredentialHandshake

ROOT = Path(__file__).resolve().parent.parent
MODULE = ROOT / "navigator_auth" / "assets" / "js" / "basic_login.js"

pytestmark = pytest.mark.skipif(shutil.which("node") is None, reason="node is not on PATH")


def run_node(source: str, data: dict) -> dict:
    """Run ES-module source under node and return its last JSON output line."""
    prelude = f"const input = {json.dumps(data)};\n"
    result = subprocess.run(
        ["node", "--input-type=module", "-"],
        input=prelude + source,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout.splitlines()[-1])


@pytest_asyncio.fixture
async def store():
    """A CredentialHandshake on the configured Redis (REDIS_AUTH_URL)."""
    handshake = CredentialHandshake()
    yield handshake
    await handshake.close()


ENCRYPT = """
const { encryptCredentials } = await import(input.module);
const envelope = await encryptCredentials(input.handshake, input.username, input.password, input.options);
console.log(JSON.stringify({ envelope }));
"""


EXPORTS = """
const module = await import(input.module);
console.log(JSON.stringify({ exports: Object.keys(module).sort() }));
"""


STUB_LOGIN = """
const { basicLogin } = await import(input.module);
const calls = [];
const stub = async (url, init) => {
  calls.push({
    url,
    method: init?.method ?? "GET",
    headers: Object.fromEntries(new Headers(init?.headers ?? {})),
    body: init?.body,
  });
  const answer = input.answers.shift();
  return new Response(JSON.stringify(answer.body), { status: answer.status });
};
const result = { calls };
try {
  result.value = await basicLogin(input.baseUrl, "ana", "s3cret", { fetch: stub, method: input.method });
} catch (error) {
  result.error = { status: error.status, body: error.body };
}
console.log(JSON.stringify(result));
"""


@pytest.mark.asyncio
async def test_js_envelope_opens_in_python(store):
    data = {
        "module": MODULE.as_uri(),
        "handshake": await store.create(),
        "username": "josé",
        "password": "contraseña ✓",
        "options": {},
    }
    envelope = run_node(ENCRYPT, data)["envelope"]
    assert await store.open(envelope, ("username", "password")) == ("josé", "contraseña ✓")


@pytest.mark.asyncio
async def test_js_custom_field_names(store):
    data = {
        "module": MODULE.as_uri(),
        "handshake": await store.create(),
        "username": "ana",
        "password": "s3cret",
        "options": {"usernameField": "email", "passwordField": "passphrase"},
    }
    envelope = run_node(ENCRYPT, data)["envelope"]
    assert await store.open(envelope, ("email", "passphrase")) == ("ana", "s3cret")


def test_js_module_exports_and_is_silent():
    """The module has only its public API and does not write credentials to a console."""
    source = MODULE.read_text()
    assert "console." not in source
    assert not any(line.lstrip().startswith("import ") for line in source.splitlines())
    assert run_node(EXPORTS, {"module": MODULE.as_uri()})["exports"] == [
        "basicLogin",
        "encryptCredentials",
        "requestHandshake",
    ]


def test_js_login_has_no_plaintext_fallback():
    """A 404 from the handshake rejects, and the login endpoint is never called."""
    data = {
        "module": MODULE.as_uri(),
        "baseUrl": "http://api.test/",
        "method": "POST",
        "answers": [{"status": 404, "body": {"reason": "Not Found"}}],
    }
    result = run_node(STUB_LOGIN, data)
    assert result["error"] == {"status": 404, "body": {"reason": "Not Found"}}
    assert result["calls"] == [
        {"url": "http://api.test/auth/basic/handshake", "method": "POST", "headers": {}}
    ]


@pytest.mark.asyncio
@pytest.mark.parametrize("method", ["POST", "GET"])
async def test_js_login_sends_envelope(store, method):
    """POST and GET carry only an envelope that the Python implementation opens."""
    data = {
        "module": MODULE.as_uri(),
        "baseUrl": "http://api.test/",
        "method": method,
        "answers": [
            {"status": 200, "body": await store.create()},
            {"status": 200, "body": {"token": "opaque-token"}},
        ],
    }
    result = run_node(STUB_LOGIN, data)
    assert result["value"] == {"token": "opaque-token"}
    assert result["calls"][0] == {
        "url": "http://api.test/auth/basic/handshake",
        "method": "POST",
        "headers": {},
    }

    login_call = result["calls"][1]
    assert login_call["headers"]["x-auth-method"] == "BasicAuth"
    if method == "POST":
        assert login_call["url"] == "http://api.test/api/v1/login"
        assert login_call["headers"]["content-type"] == "application/json"
        payload = json.loads(login_call["body"])
        assert set(payload) == {"credentials"}
        envelope = payload["credentials"]
    else:
        assert login_call["headers"] == {"x-auth-method": "BasicAuth"}
        assert "body" not in login_call
        prefix = "http://api.test/api/v1/login?credentials="
        assert login_call["url"].startswith(prefix)
        envelope = login_call["url"].removeprefix(prefix)

    assert await store.open(envelope, ("username", "password")) == ("ana", "s3cret")
