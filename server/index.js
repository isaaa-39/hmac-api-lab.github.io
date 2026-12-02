import http from "node:http";
import crypto from "node:crypto";

const PORT = Number(process.env.PORT) || 10000;
const API_KEY_ID = process.env.HMAC_KEY_ID;
const HMAC_SECRET = process.env.HMAC_SECRET;
const ALLOWED_ORIGIN = process.env.ALLOWED_ORIGIN || "*";
const MAX_CLOCK_SKEW_SECONDS = 300;
const MAX_BODY_BYTES = 64 * 1024;
const nonceStore = new Map();

if (!API_KEY_ID || !HMAC_SECRET) {
  console.error("Missing required environment variables: HMAC_KEY_ID and HMAC_SECRET.");
  process.exit(1);
}
if (Buffer.byteLength(HMAC_SECRET, "utf8") < 32) {
  console.error("HMAC_SECRET must be at least 32 bytes. Use a long random secret.");
  process.exit(1);
}

function sendJson(res, status, data) {
  const payload = JSON.stringify(data);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": Buffer.byteLength(payload),
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff"
  });
  res.end(payload);
}

function safeHexEqual(receivedHex, expectedHex) {
  if (!/^[0-9a-f]{64}$/i.test(receivedHex) || !/^[0-9a-f]{64}$/i.test(expectedHex)) return false;
  const received = Buffer.from(receivedHex, "hex");
  const expected = Buffer.from(expectedHex, "hex");
  return received.length === expected.length && crypto.timingSafeEqual(received, expected);
}

function readRawBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let totalBytes = 0;
    let tooLarge = false;
    req.on("data", chunk => {
      totalBytes += chunk.length;
      if (totalBytes > MAX_BODY_BYTES) {
        tooLarge = true;
        chunks.length = 0;
      } else if (!tooLarge) {
        chunks.push(chunk);
      }
    });
    req.on("end", () => {
      if (tooLarge) {
        const error = new Error("Request body is too large.");
        error.statusCode = 413;
        reject(error);
      } else {
        resolve(Buffer.concat(chunks).toString("utf8"));
      }
    });
    req.on("error", reject);
  });
}

const server = http.createServer(async (req, res) => {
  const origin = req.headers.origin;
  if (ALLOWED_ORIGIN === "*" || origin === ALLOWED_ORIGIN) {
    res.setHeader("Access-Control-Allow-Origin", ALLOWED_ORIGIN === "*" ? "*" : origin);
  }
  res.setHeader("Vary", "Origin");
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type, X-API-Key, X-Timestamp, X-Nonce, X-Signature");

  if (req.method === "OPTIONS") {
    res.writeHead(204);
    return res.end();
  }

  const requestUrl = new URL(req.url || "/", `http://${req.headers.host || "localhost"}`);

  if (req.method === "GET" && requestUrl.pathname === "/health") {
    return sendJson(res, 200, {
      ok: true,
      service: "HMAC API Authentication Server",
      status: "running"
    });
  }

  if (req.method !== "POST" || requestUrl.pathname !== "/api/protected") {
    return sendJson(res, 404, { ok: false, error: "Route not found." });
  }

  let rawBody;
  try {
    rawBody = await readRawBody(req);
  } catch (error) {
    return sendJson(res, error.statusCode || 400, { ok: false, error: error.message || "Could not read request body." });
  }

  const keyId = req.headers["x-api-key"] || "";
  const timestampText = req.headers["x-timestamp"] || "";
  const nonce = req.headers["x-nonce"] || "";
  const receivedSignature = req.headers["x-signature"] || "";

  if (!keyId || !timestampText || !nonce || !receivedSignature) {
    return sendJson(res, 401, { ok: false, error: "Missing authentication headers." });
  }
  if (keyId !== API_KEY_ID) {
    return sendJson(res, 401, { ok: false, error: "Unknown API key ID." });
  }
  if (!/^\d{10}$/.test(timestampText)) {
    return sendJson(res, 401, { ok: false, error: "Invalid timestamp format." });
  }
  if (!/^[A-Za-z0-9-]{16,100}$/.test(nonce)) {
    return sendJson(res, 401, { ok: false, error: "Invalid nonce format." });
  }

  const timestamp = Number(timestampText);
  const nowSeconds = Math.floor(Date.now() / 1000);
  if (Math.abs(nowSeconds - timestamp) > MAX_CLOCK_SKEW_SECONDS) {
    return sendJson(res, 401, { ok: false, error: "Request timestamp is outside the allowed 5-minute window." });
  }

  // This canonical message must match the client's byte-for-byte input.
  const canonicalMessage = [keyId, req.method, requestUrl.pathname, timestampText, nonce, rawBody].join("\n");
  const expectedSignature = crypto
    .createHmac("sha256", HMAC_SECRET)
    .update(canonicalMessage, "utf8")
    .digest("hex");

  if (!safeHexEqual(receivedSignature, expectedSignature)) {
    return sendJson(res, 401, { ok: false, error: "HMAC signature verification failed." });
  }

  // Expire old nonces and prevent reuse of a successfully authenticated nonce.
  const nowMs = Date.now();
  for (const [storedNonce, expiresAt] of nonceStore) {
    if (expiresAt <= nowMs) nonceStore.delete(storedNonce);
  }
  const nonceKey = `${keyId}:${nonce}`;
  if (nonceStore.has(nonceKey)) {
    return sendJson(res, 409, { ok: false, error: "Replay detected: this nonce has already been used." });
  }
  nonceStore.set(nonceKey, nowMs + MAX_CLOCK_SKEW_SECONDS * 1000);

  let payload;
  try {
    payload = rawBody ? JSON.parse(rawBody) : null;
  } catch {
    return sendJson(res, 400, { ok: false, error: "Body is not valid JSON." });
  }

  return sendJson(res, 200, {
    ok: true,
    message: "HMAC signature successfully verified by the backend.",
    verification: "SERVER_SIDE",
    algorithm: "HMAC-SHA256",
    keyId,
    method: req.method,
    path: requestUrl.pathname,
    timestamp,
    nonceAccepted: true,
    receivedPayload: payload
  });
});

server.listen(PORT, "0.0.0.0", () => {
  console.log(`HMAC API server listening on port ${PORT}`);
});
