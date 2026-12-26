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
    assert result["calls"] == [{"url": "http://api.test/auth/basic/handshake", "method": "POST", "headers": {}}]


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


POSTMAN_SCRIPT = ROOT / "examples" / "postman" / "basic_login_prerequest.js"


POSTMAN = """
import { readFileSync } from "node:fs";
const vars = new Map(Object.entries(input.variables));
const requests = [];
const output = [];
const answers = [...input.answers];
const pm = {
  collectionVariables: { get: (key) => vars.get(key), set: (key, value) => vars.set(key, value) },
  sendRequest(request, callback) {
    requests.push({ url: request.url, body: JSON.parse(request.body.raw) });
    const { code, body } = answers.shift();
    callback(null, { code, json: () => body });
  },
};
const record = (...args) => output.push(args.join(" "));
const stubConsole = { log: record, info: record, warn: record, error: record };
const AsyncFunction = (async () => {}).constructor;
await new AsyncFunction("pm", "console", readFileSync(input.script, "utf8"))(pm, stubConsole);
console.log(JSON.stringify({ variables: Object.fromEntries(vars), requests, output }));
"""


@pytest.mark.asyncio
async def test_postman_script_envelope_opens_in_python(store):
    data = {
        "script": str(POSTMAN_SCRIPT),
        "variables": {"DOMAIN": "http://api.test/", "USERNAME": "ana", "PASSWORD": "s3cret-ñ"},
        "answers": [
            {"code": 200, "body": await store.create()},
            {"code": 200, "body": {"token": "tok-123", "expires_at": 1893456000}},
        ],
    }
    result = run_node(POSTMAN, data)
    handshake, login = result["requests"]
    assert handshake["url"] == "http://api.test/auth/basic/handshake"
    assert login["url"] == "http://api.test/api/v1/login"
    assert list(login["body"]) == ["credentials"]
    assert await store.open(login["body"]["credentials"], ("username", "password")) == ("ana", "s3cret-ñ")
    assert result["variables"]["Token"] == "tok-123"
    assert result["variables"]["tokenExpiry"] == "2030-01-01T00:00:00.000Z"
    assert result["output"] == []


def test_postman_script_keeps_the_sandbox_alive():
    """Postman ends the script during crypto.subtle calls unless a timer is pending."""
    source = POSTMAN_SCRIPT.read_text(encoding="utf-8")
    assert "setInterval(" in source and "clearInterval(" in source


def test_postman_script_skips_login_with_a_valid_token():
    """A future token expiry prevents any request from being sent."""
    data = {
        "script": str(POSTMAN_SCRIPT),
        "variables": {
            "DOMAIN": "http://api.test/",
            "USERNAME": "ana",
            "PASSWORD": "s3cret",
            "Token": "existing-token",
            "tokenExpiry": "2099-01-01T00:00:00.000Z",
        },
        "answers": [],
    }

    result = run_node(POSTMAN, data)

    assert result["requests"] == []
    assert result["variables"]["Token"] == "existing-token"
    assert result["variables"]["tokenExpiry"] == "2099-01-01T00:00:00.000Z"
    assert result["output"] == []


def test_postman_script_does_not_fall_back_to_plaintext():
    """A failed handshake stops the flow without exposing or sending credentials."""
    data = {
        "script": str(POSTMAN_SCRIPT),
        "variables": {"DOMAIN": "http://api.test/", "USERNAME": "ana", "PASSWORD": "s3cret"},
        "answers": [{"code": 404, "body": {"reason": "Not Found"}}],
    }

    result = run_node(POSTMAN, data)

    assert result["requests"] == [{"url": "http://api.test/auth/basic/handshake", "body": {}}]
    assert "Token" not in result["variables"]
    assert result["output"] == ["BasicAuth handshake failed: 404"]
    assert "ana" not in " ".join(result["output"])
    assert "s3cret" not in " ".join(result["output"])


def test_postman_script_plaintext_only_when_disabled():
    """With security disabled, the script sends one plaintext login POST."""
    data = {
        "script": str(POSTMAN_SCRIPT),
        "variables": {
            "DOMAIN": "http://api.test/",
            "USERNAME": "ana",
            "PASSWORD": "s3cret",
            "BASIC_SECURITY": "false",
        },
        "answers": [{"code": 200, "body": {"token": "tok-plain", "expires_at": 1893456000}}],
    }

    result = run_node(POSTMAN, data)

    assert result["requests"] == [
        {"url": "http://api.test/api/v1/login", "body": {"username": "ana", "password": "s3cret"}},
    ]
    assert result["variables"]["Token"] == "tok-plain"
    assert result["variables"]["tokenExpiry"] == "2030-01-01T00:00:00.000Z"
    assert result["output"] == []


@pytest.mark.asyncio
async def test_postman_script_custom_field_names(store):
    """USERNAME_FIELD / PASSWORD_FIELD name the values inside the envelope."""
    data = {
        "script": str(POSTMAN_SCRIPT),
        "variables": {
            "DOMAIN": "http://api.test/",
            "USERNAME": "ana",
            "PASSWORD": "s3cret",
            "USERNAME_FIELD": "email",
            "PASSWORD_FIELD": "secret",
        },
        "answers": [
            {"code": 200, "body": await store.create()},
            {"code": 200, "body": {"token": "tok-123", "expires_at": 1893456000}},
        ],
    }

    result = run_node(POSTMAN, data)

    envelope = result["requests"][1]["body"]["credentials"]
    assert await store.open(envelope, ("email", "secret")) == ("ana", "s3cret")
