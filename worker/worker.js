// Multix key server (Cloudflare Worker).
//
// Website (admin, Google sign-in):
//   POST /auth           {id_token}        -> {email, admin}
//   GET  /keys                             -> {keys:[row]}            (admin)
//   POST /keys           {count, note}     -> {created:[row]}         (admin)
//   POST /keys/revoke    {key}             -> {ok}                    (admin)
//   POST /keys/reset     {key}             -> {ok}  unbinds the PC    (admin)
// Multix app:
//   POST /activate       {key, hwid}       -> {ok, key} | {error}
//        The first PC to activate a key owns it; the app calls this again on start-up
//        so revoked keys stop working.
//
// Bindings / settings (Cloudflare dashboard -> Worker -> Settings):
//   KEYS              KV namespace
//   GOOGLE_CLIENT_ID  OAuth client id used by the website's "Sign in with Google"
//   ADMIN_EMAILS      comma-separated Google accounts allowed to manage keys
//   ALLOWED_ORIGINS   optional, comma-separated; default https://cnrcftc.github.io
//
// Row: {key, note, created, hwid, activated, lastSeen, revoked}

const ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"; // no 0/O/1/I
const KEY_RE = /^MX-[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}$/;
const HWID_RE = /^[a-f0-9]{32,64}$/;
const MAX_PER_BATCH = 50;

export default {
  async fetch(request, env) {
    const cors = corsHeaders(request, env);
    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: cors });
    const reply = (obj, status = 200) =>
      new Response(JSON.stringify(obj), { status, headers: { ...cors, "Content-Type": "application/json" } });

    const path = new URL(request.url).pathname.replace(/\/+$/, "") || "/";
    let body = {};
    if (request.method === "POST") {
      try { body = await request.json(); } catch { return reply({ error: "Invalid JSON" }, 400); }
    }

    try {
      // ---- Multix app ----
      if (path === "/activate" && request.method === "POST") return activate(env, body, reply);

      // ---- Website sign-in ----
      if (path === "/auth" && request.method === "POST") {
        const user = await verifyGoogle(env, body.id_token);
        if (!user) return reply({ error: "Google sign-in could not be verified" }, 401);
        return reply({ email: user.email, admin: isAdmin(env, user.email) });
      }

      // ---- Admin ----
      if (path === "/keys" || path.startsWith("/keys/")) {
        const user = await verifyGoogle(env, bearer(request));
        if (!user) return reply({ error: "Session expired, sign in again" }, 401);
        if (!isAdmin(env, user.email)) return reply({ error: "This account is not an admin" }, 403);

        if (path === "/keys" && request.method === "GET") return reply({ keys: await listKeys(env) });
        if (path === "/keys" && request.method === "POST") {
          const count = Math.min(MAX_PER_BATCH, Math.max(1, parseInt(body.count, 10) || 1));
          const note = String(body.note || "").slice(0, 60);
          const created = [];
          for (let i = 0; i < count; i++) {
            let key;
            do { key = newKey(); } while (await getRow(env, key));
            const row = { key, note, created: Date.now(), hwid: "", activated: 0, lastSeen: 0, revoked: false };
            await putRow(env, row);
            created.push(row);
          }
          return reply({ created });
        }
        if ((path === "/keys/revoke" || path === "/keys/reset") && request.method === "POST") {
          const row = await getRow(env, normKey(body.key));
          if (!row) return reply({ error: "Key not found" }, 404);
          if (path === "/keys/revoke") row.revoked = true;
          else { row.hwid = ""; row.activated = 0; }
          await putRow(env, row);
          return reply({ ok: true });
        }
      }
      return reply({ error: "Not found" }, 404);
    } catch (e) {
      return reply({ error: "Server error" }, 500);
    }
  },
};

async function activate(env, body, reply) {
  const key = normKey(body.key);
  const hwid = String(body.hwid || "").toLowerCase();
  if (!KEY_RE.test(key)) return reply({ error: "invalid", message: "That is not a valid key" }, 404);
  if (!HWID_RE.test(hwid)) return reply({ error: "bad_request", message: "Missing device id" }, 400);
  const row = await getRow(env, key);
  if (!row) return reply({ error: "invalid", message: "That is not a valid key" }, 404);
  if (row.revoked) return reply({ error: "revoked", message: "This key has been revoked" }, 403);
  if (row.hwid && row.hwid !== hwid)
    return reply({ error: "other_pc", message: "This key is already in use on another PC" }, 409);
  const now = Date.now();
  if (!row.hwid) { row.hwid = hwid; row.activated = now; }
  // Only write lastSeen occasionally to stay well inside KV write limits.
  if (!row.lastSeen || now - row.lastSeen > 6 * 3600 * 1000 || row.activated === now) {
    row.lastSeen = now;
    await putRow(env, row);
  }
  return reply({ ok: true, key: row.key });
}

// ---- helpers ----
function newKey() {
  const b = crypto.getRandomValues(new Uint8Array(12));
  const s = Array.from(b, (x) => ALPHABET[x % 32]).join("");
  return `MX-${s.slice(0, 4)}-${s.slice(4, 8)}-${s.slice(8, 12)}`;
}
function normKey(k) { return String(k || "").trim().toUpperCase(); }
function bearer(req) { const h = req.headers.get("Authorization") || ""; return h.startsWith("Bearer ") ? h.slice(7) : ""; }
function isAdmin(env, email) {
  const list = String(env.ADMIN_EMAILS || "").toLowerCase().split(",").map((s) => s.trim()).filter(Boolean);
  return !!email && list.includes(String(email).toLowerCase());
}

async function getRow(env, key) {
  if (!key) return null;
  const v = await env.KEYS.get("k:" + key);
  return v ? JSON.parse(v) : null;
}
async function putRow(env, row) {
  // The row is mirrored into metadata so the admin list needs a single KV list() call.
  await env.KEYS.put("k:" + row.key, JSON.stringify(row), { metadata: row });
}
async function listKeys(env) {
  const rows = [];
  let cursor;
  do {
    const page = await env.KEYS.list({ prefix: "k:", cursor });
    for (const k of page.keys) if (k.metadata) rows.push(k.metadata);
    cursor = page.list_complete ? undefined : page.cursor;
  } while (cursor);
  rows.sort((a, b) => b.created - a.created);
  return rows;
}

// Verifies a Google ID token (from the website's Google sign-in button) with Google.
async function verifyGoogle(env, idToken) {
  if (!idToken || !env.GOOGLE_CLIENT_ID) return null;
  const r = await fetch("https://oauth2.googleapis.com/tokeninfo?id_token=" + encodeURIComponent(idToken));
  if (!r.ok) return null;
  const t = await r.json();
  const issOk = t.iss === "accounts.google.com" || t.iss === "https://accounts.google.com";
  const fresh = Number(t.exp) * 1000 > Date.now();
  const verified = t.email_verified === true || t.email_verified === "true";
  if (t.aud !== env.GOOGLE_CLIENT_ID || !issOk || !fresh || !verified) return null;
  return { email: t.email };
}

function corsHeaders(request, env) {
  const allowed = String(env.ALLOWED_ORIGINS || "https://cnrcftc.github.io").split(",").map((s) => s.trim());
  const origin = request.headers.get("Origin") || "";
  return {
    "Access-Control-Allow-Origin": allowed.includes(origin) ? origin : allowed[0],
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization",
    "Access-Control-Max-Age": "86400",
    Vary: "Origin",
  };
}
