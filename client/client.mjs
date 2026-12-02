// Optional trusted-client example. Run this from Node.js, not from GitHub Pages.
// Set API_URL, HMAC_KEY_ID and HMAC_SECRET as environment variables first.
import crypto from "node:crypto";

const apiUrl = process.env.API_URL;
const keyId = process.env.HMAC_KEY_ID;
const secret = process.env.HMAC_SECRET;
if (!apiUrl || !keyId || !secret) {
  console.error("Set API_URL, HMAC_KEY_ID and HMAC_SECRET environment variables.");
  process.exit(1);
}

const method = "POST";
const path = "/api/protected";
const timestamp = String(Math.floor(Date.now() / 1000));
const nonce = crypto.randomUUID();
const body = JSON.stringify({ message: "Signed from a trusted Node.js client", amount: 42 });
const canonical = [keyId, method, path, timestamp, nonce, body].join("\n");
const signature = crypto.createHmac("sha256", secret).update(canonical, "utf8").digest("hex");

const response = await fetch(new URL(path, apiUrl), {
  method,
  headers: {
    "Content-Type": "application/json",
    "X-API-Key": keyId,
    "X-Timestamp": timestamp,
    "X-Nonce": nonce,
    "X-Signature": signature
  },
  body
});

console.log(`HTTP ${response.status}`);
console.log(await response.text());
