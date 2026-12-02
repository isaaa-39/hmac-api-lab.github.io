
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
  console.error("[STARTUP] Missing HMAC_KEY_ID or HMAC_SECRET");
  process.exit(1);
}

if (Buffer.byteLength(HMAC_SECRET, "utf8") < 32) {
  console.error("[STARTUP] HMAC_SECRET must be at least 32 bytes");
  process.exit(1);
}

function log(event, details = {}) {
  console.log(JSON.stringify({
    time: new Date().toISOString(),
    event,
    ...details
  }));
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

function safeHexEqual(received, expected) {
  if (
    !/^[0-9a-f]{64}$/i.test(received) ||
    !/^[0-9a-f]{64}$/i.test(expected)
  ) {
    return false;
  }

  const a = Buffer.from(received, "hex");
  const b = Buffer.from(expected, "hex");

  return a.length === b.length &&
    crypto.timingSafeEqual(a, b);
}

function readRawBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    let tooLarge = false;

    req.on("data", chunk => {
      total += chunk.length;

      if (total > MAX_BODY_BYTES) {
        tooLarge = true;
        chunks.length = 0;
      } else if (!tooLarge) {
        chunks.push(chunk);
      }
    });

    req.on("end", () => {
      if (tooLarge) {
        const error = new Error("Request body too large");
        error.statusCode = 413;
        reject(error);
        return;
      }

      resolve(Buffer.concat(chunks).toString("utf8"));
    });

    req.on("error", reject);
  });
}

const server = http.createServer(async (req, res) => {
  const requestId = crypto.randomUUID();
  const startedAt = Date.now();

  const url = new URL(
    req.url || "/",
    `http://${req.headers.host || "localhost"}`
  );

  const path = url.pathname;
  const origin = req.headers.origin || "(no-origin)";

  function result(status, outcome, reason) {
    log("API_RESPONSE", {
      requestId,
      method: req.method,
      path,
      status,
      result: outcome,
      reason,
      durationMs: Date.now() - startedAt
    });
  }

  log("API_REQUEST", {
    requestId,
    method: req.method,
    path,
    origin
  });

  if (ALLOWED_ORIGIN === "*" || origin === ALLOWED_ORIGIN) {
    res.setHeader(
      "Access-Control-Allow-Origin",
      ALLOWED_ORIGIN === "*" ? "*" : origin
    );
  }

  res.setHeader("Vary", "Origin");
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  res.setHeader(
    "Access-Control-Allow-Headers",
    "Content-Type, X-API-Key, X-Timestamp, X-Nonce, X-Signature"
  );

  if (req.method === "OPTIONS") {
    log("CORS_PREFLIGHT", { requestId, status: 204 });
    res.writeHead(204);
    return res.end();
  }

  if (req.method === "GET" && path === "/health") {
    result(200, "HEALTH_OK", "SERVER_RUNNING");

    return sendJson(res, 200, {
      ok: true,
      service: "HMAC API Authentication Server",
      status: "running"
    });
  }

  if (req.method !== "POST" || path !== "/api/protected") {
    result(404, "REJECTED", "ROUTE_NOT_FOUND");

    return sendJson(res, 404, {
      ok: false,
      error: "Route not found"
    });
  }

  let rawBody;

  try {
    rawBody = await readRawBody(req);
  } catch (error) {
    const status = error.statusCode || 400;
    result(status, "REJECTED", "BODY_READ_ERROR");

    return sendJson(res, status, {
      ok: false,
      error: error.message
    });
  }

  const keyId = req.headers["x-api-key"] || "";
  const timestampText = req.headers["x-timestamp"] || "";
  const nonce = req.headers["x-nonce"] || "";
  const receivedSignature = req.headers["x-signature"] || "";

  if (!keyId || !timestampText || !nonce || !receivedSignature) {
    log("HMAC_VERIFICATION", {
      requestId,
      result: "INVALID",
      reason: "MISSING_HEADERS"
    });

    result(401, "REJECTED", "MISSING_AUTH_HEADERS");

    return sendJson(res, 401, {
      ok: false,
      error: "Missing authentication headers"
    });
  }

  if (keyId !== API_KEY_ID) {
    log("HMAC_VERIFICATION", {
      requestId,
      result: "INVALID",
      reason: "UNKNOWN_KEY_ID"
    });

    result(401, "REJECTED", "UNKNOWN_KEY_ID");

    return sendJson(res, 401, {
      ok: false,
      error: "Unknown API key ID"
    });
  }

  if (!/^\d{10}$/.test(timestampText)) {
    log("HMAC_VERIFICATION", {
      requestId,
      result: "INVALID",
      reason: "INVALID_TIMESTAMP"
    });

    result(401, "REJECTED", "INVALID_TIMESTAMP");

    return sendJson(res, 401, {
      ok: false,
      error: "Invalid timestamp"
    });
  }

  if (!/^[A-Za-z0-9-]{16,100}$/.test(nonce)) {
    log("HMAC_VERIFICATION", {
      requestId,
      result: "INVALID",
      reason: "INVALID_NONCE"
    });

    result(401, "REJECTED", "INVALID_NONCE");

    return sendJson(res, 401, {
      ok: false,
      error: "Invalid nonce"
    });
  }

  const timestamp = Number(timestampText);
  const nowSeconds = Math.floor(Date.now() / 1000);

  if (Math.abs(nowSeconds - timestamp) > MAX_CLOCK_SKEW_SECONDS) {
    log("HMAC_VERIFICATION", {
      requestId,
      result: "INVALID",
      reason: "TIMESTAMP_EXPIRED"
    });

    result(401, "REJECTED", "TIMESTAMP_EXPIRED");

    return sendJson(res, 401, {
      ok: false,
      error: "Timestamp outside allowed 5-minute window"
    });
  }

  // Reconstruct the exact message signed by the client.
  const canonicalMessage = [
    keyId,
    req.method,
    path,
    timestampText,
    nonce,
    rawBody
  ].join("\n");

  // REAL SERVER-SIDE HMAC-SHA256 verification.
  const expectedSignature = crypto
    .createHmac("sha256", HMAC_SECRET)
    .update(canonicalMessage, "utf8")
    .digest("hex");

  if (!safeHexEqual(receivedSignature, expectedSignature)) {
    log("HMAC_VERIFICATION", {
      requestId,
      keyId,
      algorithm: "HMAC-SHA256",
      result: "INVALID",
      reason: "SIGNATURE_MISMATCH"
    });

    result(401, "REJECTED", "SIGNATURE_MISMATCH");

    return sendJson(res, 401, {
      ok: false,
      error: "HMAC signature verification failed"
    });
  }

  log("HMAC_VERIFICATION", {
    requestId,
    keyId,
    algorithm: "HMAC-SHA256",
    result: "VALID"
  });

  // Remove expired nonces.
  const nowMs = Date.now();

  for (const [storedNonce, expiresAt] of nonceStore) {
    if (expiresAt <= nowMs) {
      nonceStore.delete(storedNonce);
    }
  }

  // Detect replay attacks.
  const nonceKey = `${keyId}:${nonce}`;

  if (nonceStore.has(nonceKey)) {
    log("REPLAY_CHECK", {
      requestId,
      result: "REPLAY_DETECTED"
    });

    result(409, "REJECTED", "NONCE_ALREADY_USED");

    return sendJson(res, 409, {
      ok: false,
      error: "Replay detected: nonce already used"
    });
  }

  nonceStore.set(
    nonceKey,
    nowMs + MAX_CLOCK_SKEW_SECONDS * 1000
  );

  log("REPLAY_CHECK", {
    requestId,
    result: "NONCE_ACCEPTED"
  });

  let payload;

  try {
    payload = rawBody ? JSON.parse(rawBody) : null;
  } catch {
    result(400, "REJECTED", "INVALID_JSON");

    return sendJson(res, 400, {
      ok: false,
      error: "Invalid JSON body"
    });
  }

  log("AUTHENTICATION_SUCCESS", {
    requestId,
    keyId,
    verification: "SERVER_SIDE"
  });

  result(200, "ACCEPTED", "HMAC_VALID");

  return sendJson(res, 200, {
    ok: true,
    message: "HMAC signature successfully verified by the backend",
    verification: "SERVER_SIDE",
    algorithm: "HMAC-SHA256",
    keyId,
    method: req.method,
    path,
    timestamp,
    nonceAccepted: true,
    receivedPayload: payload
  });
});

server.listen(PORT, "0.0.0.0", () => {
  log("SERVER_STARTED", {
    port: PORT,
    service: "HMAC API Authentication Server"
  });
});
