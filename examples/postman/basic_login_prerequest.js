// navigator-auth: BasicAuth login for Postman. Paste into the collection's "Pre-request Script".
//
// Collection variables read:    DOMAIN, USERNAME, PASSWORD, BASIC_SECURITY ("true" | "false", default "true"),
//                               USERNAME_FIELD, PASSWORD_FIELD (optional; the server's AUTH_USERNAME_ATTRIBUTE
//                               and AUTH_PASSWORD_ATTRIBUTE, default "username" and "password")
// Collection variables written: Token, tokenExpiry (ISO-8601)
//
// BASIC_SECURITY=true  -> handshake + encrypted envelope (server with AUTH_BASIC_SECURITY=true).
// BASIC_SECURITY=false -> plaintext POST (server with the flag off). Never used as a fallback.

const vars = pm.collectionVariables;

function send(request) {
  return new Promise((resolve, reject) => {
    pm.sendRequest(request, (error, response) => (error ? reject(error) : resolve(response)));
  });
}

function jsonPost(path, body) {
  return send({
    url: vars.get("DOMAIN").replace(/\/+$/, "") + path,
    method: "POST",
    header: { "Content-Type": "application/json", "x-auth-method": "BasicAuth" },
    body: { mode: "raw", raw: JSON.stringify(body) },
  });
}

function toBase64Url(data) {
  let binary = "";
  for (const byte of new Uint8Array(data)) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromBase64Url(text) {
  const binary = atob(text.replace(/-/g, "+").replace(/_/g, "/"));
  return Uint8Array.from(binary, (char) => char.charCodeAt(0));
}

async function encryptCredentials(handshake, credentials) {
  const encoder = new TextEncoder();
  const curve = { name: "ECDH", namedCurve: "P-256" };
  const pair = await crypto.subtle.generateKey(curve, false, ["deriveBits"]);
  const serverKey = await crypto.subtle.importKey("raw", fromBase64Url(handshake.public_key), curve, false, []);
  const shared = await crypto.subtle.deriveBits({ name: "ECDH", public: serverKey }, pair.privateKey, 256);
  const secret = await crypto.subtle.importKey("raw", shared, "HKDF", false, ["deriveKey"]);
  const key = await crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: encoder.encode(handshake.kid),
      info: encoder.encode("navigator-auth/basic-login/v1"),
    },
    secret,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt"],
  );
  const epk = toBase64Url(await crypto.subtle.exportKey("raw", pair.publicKey));
  const header = `v1.${handshake.kid}.${epk}`;
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: encoder.encode(header) },
    key,
    encoder.encode(JSON.stringify(credentials)),
  );
  return `${header}.${toBase64Url(iv)}.${toBase64Url(ciphertext)}`;
}

async function login() {
  let body = {
    [vars.get("USERNAME_FIELD") || "username"]: vars.get("USERNAME"),
    [vars.get("PASSWORD_FIELD") || "password"]: vars.get("PASSWORD"),
  };
  if (String(vars.get("BASIC_SECURITY") ?? "true").toLowerCase() !== "false") {
    const handshake = await jsonPost("/auth/basic/handshake", {});
    if (handshake.code !== 200) {
      console.error(`BasicAuth handshake failed: ${handshake.code}`);
      return;
    }
    body = { credentials: await encryptCredentials(handshake.json(), body) };
  }
  const response = await jsonPost("/api/v1/login", body);
  if (response.code !== 200) {
    console.error(`BasicAuth login failed: ${response.code}`);
    return;
  }
  const session = response.json();
  vars.set("Token", session.token);
  vars.set("tokenExpiry", new Date(session.expires_at * 1000).toISOString());
}

const expiry = Date.parse(vars.get("tokenExpiry") ?? "");
if (!vars.get("Token") || !(Date.now() < expiry)) {
  // Postman ends a script when no timer or request is pending, and crypto.subtle promises do
  // not count. Without this timer the script stops, with no error, right after the handshake.
  const keepAlive = setInterval(() => {}, 200);
  try {
    await login();
  } finally {
    clearInterval(keepAlive);
  }
}
