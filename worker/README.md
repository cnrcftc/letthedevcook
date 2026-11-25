# Multix key server

A Cloudflare Worker that stores Multix access keys. The website's Admin panel creates,
lists, revokes and resets keys; the Multix app activates keys against it.
Free Cloudflare plan is enough.

## 1. Google client for the website

Google Cloud Console → APIs & Services → Credentials → **Create credentials → OAuth client ID**

- Application type: **Web application**
- Authorized JavaScript origins: `https://cnrcftc.github.io`

Copy the client ID (`....apps.googleusercontent.com`).

## 2. Create the Worker (Cloudflare dashboard)

1. **Workers & Pages → Create → Create Worker**, name it `multix-keys`, deploy, then **Edit code**:
   replace everything with [`worker.js`](worker.js) and **Deploy**.
2. **Storage & Databases → KV → Create namespace**, e.g. `multix-keys`.
3. In the Worker: **Settings → Bindings → Add → KV namespace**, variable name **`KEYS`**, pick the namespace.
4. **Settings → Variables and Secrets**, add:
   - `GOOGLE_CLIENT_ID` = the client ID from step 1
   - `ADMIN_EMAILS` = the Google account(s) allowed to manage keys (comma-separated). Use type **Secret** so it isn't shown.
   - `ALLOWED_ORIGINS` (optional) = `https://cnrcftc.github.io` (default)
5. Note the Worker URL, e.g. `https://multix-keys.<your-subdomain>.workers.dev`.

## 3. Point the website and the app at it

- Website: in `index.html`, set `CFG.api` to the Worker URL and `CFG.clientId` to the client ID.
- App: build with `cmake -S . -B build -A x64 -DMULTIX_KEY_API=<Worker URL>`,
  or put the URL on the first line of `%APPDATA%\Multix\key_api.txt`.

## API

| Method | Path | Who | Body | Result |
|---|---|---|---|---|
| POST | `/auth` | website | `{id_token}` | `{email, admin}` |
| GET | `/keys` | admin | | `{keys:[...]}` |
| POST | `/keys` | admin | `{count (1-50), note}` | `{created:[...]}` |
| POST | `/keys/revoke` | admin | `{key}` | `{ok}` |
| POST | `/keys/reset` | admin | `{key}` | `{ok}` (unbinds the PC) |
| POST | `/activate` | app | `{key, hwid}` | `{ok}` or `{error: invalid \| revoked \| other_pc}` |

Admin requests send the Google ID token as `Authorization: Bearer <token>`; the Worker checks it
with Google and compares the email with `ADMIN_EMAILS`.
