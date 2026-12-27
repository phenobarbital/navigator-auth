/**
 * Encrypted BasicAuth login for navigator-auth (AUTH_BASIC_SECURITY=true).
 *
 * Dependency-free ES module for browsers (secure context) and Node >= 20.
 * It never logs or stores the password, the envelope or the token.
 *
 * @typedef {{kid: string, alg: string, public_key: string, expires_in: number}} Handshake
 * @typedef {{fetch?: typeof fetch, method?: "POST"|"GET", usernameField?: string, passwordField?: string,
 *            unlockCode?: string, signal?: AbortSignal}} LoginOptions
 */

const HKDF_INFO = "navigator-auth/basic-login/v1";
const P256 = { name: "ECDH", namedCurve: "P-256" };
const encoder = new TextEncoder();

/** @param {ArrayBuffer|Uint8Array} data */
function toBase64Url(data) {
  let binary = "";
  for (const byte of new Uint8Array(data)) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** @param {string} text */
function fromBase64Url(text) {
  const binary = atob(text.replace(/-/g, "+").replace(/_/g, "/"));
  return Uint8Array.from(binary, (char) => char.charCodeAt(0));
}

/** @param {string} baseUrl @param {string} path */
function endpoint(baseUrl, path) {
  return baseUrl.replace(/\/+$/, "") + path;
}

/**
 * Return the JSON body of a 200 answer; throw an Error with .status and .body otherwise.
 * @param {Response} response
 * @param {string} step
 */
async function readJson(response, step) {
  const text = await response.text();
  let body = text;
  try {
    body = JSON.parse(text);
  } catch {
    // Not JSON: keep the raw text as the error body.
  }
  if (response.status !== 200) {
    throw Object.assign(new Error(`${step} failed with status ${response.status}`), {
      status: response.status,
      body,
    });
  }
  return body;
}

/**
 * Request a single-use key: POST {baseUrl}/auth/basic/handshake.
 * @param {string} baseUrl
 * @param {LoginOptions} [options]
 * @returns {Promise<Handshake>}
 * @throws {Error} with .status (404: AUTH_BASIC_SECURITY is off on the server; 429; 503).
 */
export async function requestHandshake(baseUrl, options = {}) {
  const send = options.fetch ?? globalThis.fetch;
  const response = await send(endpoint(baseUrl, "/auth/basic/handshake"), { method: "POST" });
  return readJson(response, "Handshake");
}

/**
 * Build the "v1.<kid>.<epk>.<iv>.<ciphertext>" envelope. Pure: no network.
 * @param {Handshake} handshake
 * @param {string} username
 * @param {string} password
 * @param {LoginOptions} [options] usernameField / passwordField default to "username" / "password".
 * @returns {Promise<string>}
 */
export async function encryptCredentials(handshake, username, password, options = {}) {
  const { usernameField = "username", passwordField = "password" } = options;
  const { subtle } = globalThis.crypto;
  const pair = await subtle.generateKey(P256, false, ["deriveBits"]);
  const serverKey = await subtle.importKey("raw", fromBase64Url(handshake.public_key), P256, false, []);
  const shared = await subtle.deriveBits({ name: "ECDH", public: serverKey }, pair.privateKey, 256);
  const secret = await subtle.importKey("raw", shared, "HKDF", false, ["deriveKey"]);
  const key = await subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: encoder.encode(handshake.kid), info: encoder.encode(HKDF_INFO) },
    secret,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt"],
  );
  const epk = toBase64Url(await subtle.exportKey("raw", pair.publicKey));
  const header = `v1.${handshake.kid}.${epk}`;
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const plaintext = JSON.stringify({ [usernameField]: username, [passwordField]: password });
  const ciphertext = await subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: encoder.encode(header) },
    key,
    encoder.encode(plaintext),
  );
  return `${header}.${toBase64Url(iv)}.${toBase64Url(ciphertext)}`;
}

/** @param {Uint8Array} digest @param {number} bits */
function hasLeadingZeroBits(digest, bits) {
  const full = Math.floor(bits / 8);
  for (let index = 0; index < full; index++) {
    if (digest[index] !== 0) return false;
  }
  const rest = bits % 8;
  return rest === 0 || digest[full] >> (8 - rest) === 0;
}

/**
 * Find the counter of a proof-of-work challenge.
 * @param {{challenge: string, bits: number}} challenge  body of a 401 challenge_required answer
 * @param {{crypto?: Crypto, signal?: AbortSignal}} [options]
 * @returns {Promise<string>} the solution "<challenge>.<counter>"
 * @throws {Error} without WebCrypto or for a malformed challenge; the signal's reason when aborted.
 */
export async function solveChallenge(challenge, options = {}) {
  const subtle = (options.crypto ?? globalThis.crypto)?.subtle;
  if (!subtle) throw new Error("WebCrypto is not available: a secure context (HTTPS) or Node >= 20 is required");
  const { challenge: prefix, bits } = challenge ?? {};
  if (typeof prefix !== "string" || !Number.isInteger(bits) || bits < 1 || bits > 32) {
    throw new Error("Invalid proof-of-work challenge");
  }
  for (let counter = 0; ; counter++) {
    options.signal?.throwIfAborted();
    const solution = `${prefix}.${counter}`;
    const digest = new Uint8Array(await subtle.digest("SHA-256", encoder.encode(solution)));
    if (hasLeadingZeroBits(digest, bits)) return solution;
  }
}

/**
 * Handshake + envelope + login on {baseUrl}/api/v1/login with "X-Auth-Method: BasicAuth".
 * There is no plaintext fallback: when the handshake fails the promise rejects.
 * A first 401 "challenge_required" answer is solved and the login is repeated once, with a new handshake.
 * The proof and options.unlockCode travel in a POST body, also when options.method is "GET".
 * options.signal cancels the proof-of-work search (not the requests).
 * @param {string} baseUrl
 * @param {string} username
 * @param {string} password
 * @param {LoginOptions} [options]
 * @returns {Promise<object>} the login response body (token, refresh_token, expires_in, expires_at, ...).
 * @throws {Error} with .status and .body for any non-200 answer (the MFA challenge and a second
 * challenge_required included).
 */
export async function basicLogin(baseUrl, username, password, options = {}) {
  const send = options.fetch ?? globalThis.fetch;
  const url = endpoint(baseUrl, "/api/v1/login");
  const headers = { "X-Auth-Method": "BasicAuth" };
  let pow;
  for (let attempt = 0; ; attempt++) {
    // A handshake key is single use: the retry needs a new key and a new envelope.
    const handshake = await requestHandshake(baseUrl, options);
    const credentials = await encryptCredentials(handshake, username, password, options);
    // The server reads the proof and the unlock code from the body only, never from the query string.
    const response =
      options.method === "GET" && !pow && !options.unlockCode
        ? await send(`${url}?${new URLSearchParams({ credentials })}`, { headers })
        : await send(url, {
            method: "POST",
            headers: { ...headers, "Content-Type": "application/json" },
            body: JSON.stringify({ credentials, pow, unlock_code: options.unlockCode || undefined }),
          });
    try {
      return await readJson(response, "Login");
    } catch (error) {
      if (attempt || error.status !== 401 || error.body?.code !== "challenge_required") throw error;
      pow = await solveChallenge(error.body, options);
    }
  }
}
