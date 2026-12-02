# HMAC API Authentication — real backend practical

This project uses **GitHub Pages for the static frontend** and a **real Node.js/Express API on Render**. The browser creates an HMAC-SHA256 request signature; the backend independently recalculates and verifies it using a secret stored in Render environment variables. The secret is not committed to GitHub.

## Project structure

```text
hmac-api-auth-real/
├── index.html          # GitHub Pages frontend
├── README.md
├── server/
│   ├── index.js        # Real API backend and HMAC verification
│   └── package.json
└── client/
    └── client.mjs      # Optional trusted Node.js client
```

## A. Deploy the backend on Render

1. Push all project files to a GitHub repository. Keep `index.html` in the repository root.
2. In Render, select **New → Web Service** and connect that repository.
3. Set these service fields:
   - Runtime: **Node**
   - Root Directory: `server`
   - Build Command: `npm install`
   - Start Command: `npm start`
   - Instance Type: **Free** (fine for a classroom demonstration)
4. In the service's **Environment** section, add:
   - `HMAC_KEY_ID` = `student-demo`
   - `HMAC_SECRET` = a random secret at least 32 bytes long
   - `ALLOWED_ORIGIN` = `*` for the first test
5. Deploy the service. Copy the service URL, for example `https://your-service.onrender.com`.
6. Test `https://your-service.onrender.com/health`. It should return JSON with `"status":"running"`.

### Generate a random secret on Windows PowerShell

Run:

```powershell
$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
$bytes = New-Object byte[] 32
$rng.GetBytes($bytes)
[Convert]::ToBase64String($bytes)
$rng.Dispose()
```

Copy the output into Render's `HMAC_SECRET` value. You will enter the same value into the lab page when testing. Do not put it in `index.html`, GitHub, screenshots, or a public report.

## B. Publish the frontend on GitHub Pages

1. In the GitHub repository, open **Settings → Pages**.
2. Under **Build and deployment**, choose **Deploy from a branch**.
3. Select branch `main` and folder `/(root)`, then save.
4. Open the published GitHub Pages address.
5. In the page:
   - Backend URL: paste the Render URL (without `/health` or `/api/protected`)
   - API Key ID: `student-demo`
   - HMAC Secret Key: paste the exact value stored in Render as `HMAC_SECRET`
   - Press **İmzala və serverə göndər**

The first request may take longer if the free Render service has been idle. Check `/health` first if the page reports a connection error.

## C. Practical tests

1. **Valid request:** Press `İmzala və serverə göndər`. Expected result: HTTP `200`, with `verification: SERVER_SIDE`.
2. **Modified signature:** Press `Dəyişdirilmiş imza göndər`. Expected result: HTTP `401`, `HMAC signature verification failed`.
3. **Replay attack:** First send one valid request, then press `Son sorğunu təkrar göndər`. Expected result: HTTP `409`, `Replay detected`.
4. **Wrong secret:** Enter a different secret and send. Expected result: HTTP `401`.
5. **Old timestamp:** The backend rejects timestamps outside the five-minute window. The page creates a fresh timestamp for each newly signed request.

## D. How the signature is constructed

The client and server create exactly the same canonical string:

```text
API_KEY_ID
HTTP_METHOD
API_PATH
TIMESTAMP
NONCE
REQUEST_BODY
```

Then:

```text
signature = HMAC_SHA256(HMAC_SECRET, canonical_string)
```

The client sends these headers:

```http
X-API-Key: student-demo
X-Timestamp: <unix-seconds>
X-Nonce: <unique-random-value>
X-Signature: <64-character-hex-signature>
```

The backend reads the secret from its environment, recalculates the expected HMAC, compares the signatures using `crypto.timingSafeEqual`, checks the timestamp and refuses a nonce that has already been accepted.

## E. Important security notes for the teacher

- GitHub Pages only serves static HTML/CSS/JavaScript; it does not run Node.js backend code.
- Render runs the actual backend. The backend secret is configured in Render Environment Variables and is not part of the GitHub repository.
- The browser lab asks the student to enter a practice key so it can create a request signature. This is for demonstration only. A public browser app cannot keep a shared HMAC secret confidential from its users. A real production integration should sign requests from a trusted server-side client, not expose a permanent API secret in frontend JavaScript.
- The nonce store in this classroom version is in memory. It resets if the service restarts or sleeps. A production system should use shared persistent storage (for example Redis) for nonce tracking, plus rate limits, key rotation, strict origin policy where relevant, and HTTPS.
- CORS is not authentication. HMAC verification is what authenticates the request.
- Render Free services can spin down after inactivity. This affects response time, not the HMAC validation logic.

## Optional: run the trusted Node.js client

The `client/client.mjs` sample keeps the secret in the local process environment instead of a browser page. With Node.js 20+ installed, set these environment variables in PowerShell:

```powershell
$env:API_URL = "https://your-service.onrender.com"
$env:HMAC_KEY_ID = "student-demo"
$env:HMAC_SECRET = "PASTE_THE_SAME_SECRET_HERE"
node .\client\client.mjs
```

This is closer to a real server-to-server API client. Do not commit the secret or a `.env` file to GitHub.
