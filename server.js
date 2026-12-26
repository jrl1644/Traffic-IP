// Traffic-IP — standalone server
const VERSION = "26.12.25-47";   // YY.MM.DD-revision — keep in step with APP_VERSION in app-source.html
// No external dependencies: Node.js 22.5+ built-ins only (storage uses the built-in node:sqlite).
"use strict";
const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const net = require("net");
const { execFile } = require("child_process");
const { DatabaseSync } = require("node:sqlite");

const PORT = parseInt(process.env.PORT || "8187", 10);
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, "data");
const PUBLIC_DIR = path.join(__dirname, "public");
// "auto" (default): Secure on visits that arrive over HTTPS (directly or through a reverse proxy), not on plain-HTTP visits
// on your own network, where a browser would refuse a Secure cookie. "true" / "false" force it on or off.
const COOKIE_SECURE = /^(1|true|yes)$/i.test(process.env.COOKIE_SECURE || "") ? "always" : /^(0|false|no)$/i.test(process.env.COOKIE_SECURE || "") ? "never" : "auto";
const TRUST_PROXY = /^(1|true|yes)$/i.test(process.env.TRUST_PROXY || "");   // set when behind a reverse proxy, so login limits use the real client address
const SESSION_DAYS = parseFloat(process.env.SESSION_DAYS || "14");
const DB_PATH = path.join(DATA_DIR, "traffic-ip.sqlite");
const LEGACY_JSON = path.join(DATA_DIR, "db.json");            // storage used before v26.11.11-16; imported once
const BACKUP_DIR = path.join(DATA_DIR, "backups");
const MAX_BODY = 512 * 1024;
const FILES_DIR = path.join(DATA_DIR, "files");                 // photos and documents attached to intersections
const MAX_UPLOAD = Math.max(1, parseInt(process.env.MAX_UPLOAD_MB || "50", 10)) * 1024 * 1024;
const CHANGELOG_DAYS = Math.max(1, parseInt(process.env.CHANGELOG_DAYS || "365", 10));

/* ------------------------------------------------------------------ storage (SQLite)
   One row per record (intersection, device, pool…), stored as JSON. Device IPs are indexed,
   so the duplicate-IP check stays instant at any size. Every write is saved immediately and safely. */
fs.mkdirSync(BACKUP_DIR, { recursive: true });
fs.mkdirSync(FILES_DIR, { recursive: true });
const db = new DatabaseSync(DB_PATH);
db.exec(`
  PRAGMA journal_mode = WAL;
  PRAGMA synchronous = NORMAL;
  PRAGMA busy_timeout = 5000;
  CREATE TABLE IF NOT EXISTS docs (coll TEXT NOT NULL, id TEXT NOT NULL, data TEXT NOT NULL, PRIMARY KEY (coll, id)) WITHOUT ROWID;
  CREATE INDEX IF NOT EXISTS docs_device_ip ON docs (json_extract(data, '$.ip')) WHERE coll = 'devices';
  CREATE TABLE IF NOT EXISTS users (id TEXT PRIMARY KEY, username TEXT NOT NULL UNIQUE COLLATE NOCASE, data TEXT NOT NULL);
  CREATE TABLE IF NOT EXISTS sessions (key TEXT PRIMARY KEY, user_id TEXT NOT NULL, expires INTEGER NOT NULL);
  CREATE INDEX IF NOT EXISTS sessions_user ON sessions (user_id);
  CREATE TABLE IF NOT EXISTS changelog (id INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT NOT NULL, user_id TEXT, username TEXT,
    action TEXT NOT NULL, coll TEXT, doc_id TEXT, summary TEXT NOT NULL, before TEXT, after TEXT);
  CREATE INDEX IF NOT EXISTS changelog_at ON changelog (at);
  CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
  CREATE TABLE IF NOT EXISTS push_subs (endpoint TEXT PRIMARY KEY, user_id TEXT NOT NULL, p256dh TEXT NOT NULL, auth TEXT NOT NULL, added TEXT NOT NULL);
  CREATE INDEX IF NOT EXISTS push_subs_user ON push_subs (user_id);
`);
const Q = {
  getDoc: db.prepare("SELECT data FROM docs WHERE coll = ? AND id = ?"),
  listDocs: db.prepare("SELECT id, data FROM docs WHERE coll = ? ORDER BY id"),
  putDoc: db.prepare("INSERT INTO docs (coll, id, data) VALUES (?, ?, ?) ON CONFLICT (coll, id) DO UPDATE SET data = excluded.data"),
  delDoc: db.prepare("DELETE FROM docs WHERE coll = ? AND id = ?"),
  allDocs: db.prepare("SELECT coll, id, data FROM docs ORDER BY coll, id"),
  clearDocs: db.prepare("DELETE FROM docs"),
  ipUsers: db.prepare("SELECT id, data FROM docs WHERE coll = 'devices' AND json_extract(data, '$.ip') = ? AND id <> ? LIMIT 1000"),
  interDocs: db.prepare("SELECT data FROM docs WHERE coll = 'intersections'"),
  deviceStreets: db.prepare("SELECT json_extract(data, '$.street1') AS s1, json_extract(data, '$.street2') AS s2 FROM docs WHERE coll = 'devices'"),
  deviceIps: db.prepare("SELECT DISTINCT json_extract(data, '$.ip') AS ip FROM docs WHERE coll = 'devices'"),
  countColl: db.prepare("SELECT COUNT(*) AS n FROM docs WHERE coll = ?"),
  getUser: db.prepare("SELECT data FROM users WHERE id = ?"),
  findUser: db.prepare("SELECT data FROM users WHERE username = ?"),
  listUsers: db.prepare("SELECT data FROM users ORDER BY username"),
  countUsers: db.prepare("SELECT COUNT(*) AS n FROM users"),
  putUser: db.prepare("INSERT INTO users (id, username, data) VALUES (?, ?, ?) ON CONFLICT (id) DO UPDATE SET username = excluded.username, data = excluded.data"),
  delUser: db.prepare("DELETE FROM users WHERE id = ?"),
  getSession: db.prepare("SELECT user_id, expires FROM sessions WHERE key = ?"),
  putSession: db.prepare("INSERT INTO sessions (key, user_id, expires) VALUES (?, ?, ?)"),
  delSession: db.prepare("DELETE FROM sessions WHERE key = ?"),
  delUserSessions: db.prepare("DELETE FROM sessions WHERE user_id = ? AND key <> ?"),
  pruneSessions: db.prepare("DELETE FROM sessions WHERE expires < ?"),
  addLog: db.prepare("INSERT INTO changelog (at, user_id, username, action, coll, doc_id, summary, before, after) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"),
  pruneLog: db.prepare("DELETE FROM changelog WHERE at < ?"),
  getMeta: db.prepare("SELECT value FROM meta WHERE key = ?"),
  putMeta: db.prepare("INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value"),
  putSub: db.prepare("INSERT INTO push_subs (endpoint, user_id, p256dh, auth, added) VALUES (?, ?, ?, ?, ?) ON CONFLICT (endpoint) DO UPDATE SET user_id = excluded.user_id, p256dh = excluded.p256dh, auth = excluded.auth"),
  getSub: db.prepare("SELECT endpoint, user_id, p256dh, auth FROM push_subs WHERE endpoint = ?"),
  delSub: db.prepare("DELETE FROM push_subs WHERE endpoint = ?"),
  delUserSubs: db.prepare("DELETE FROM push_subs WHERE user_id = ?"),
  userSubs: db.prepare("SELECT endpoint, user_id, p256dh, auth FROM push_subs WHERE user_id = ?"),
  allSubs: db.prepare("SELECT endpoint, user_id, p256dh, auth FROM push_subs"),
  countUserSubs: db.prepare("SELECT COUNT(*) AS n FROM push_subs WHERE user_id = ?"),
};
function tx(fn) { db.exec("BEGIN IMMEDIATE"); try { const r = fn(); db.exec("COMMIT"); return r; } catch (e) { try { db.exec("ROLLBACK"); } catch {} throw e; } }

const RESERVED = new Set(["__proto__", "constructor", "prototype"]);
const parse = t => { try { return JSON.parse(t); } catch { return null; } };
function getDoc(c, id) { const r = Q.getDoc.get(c, id); return r ? parse(r.data) : undefined; }
function putDoc(c, id, data) { if (c === "devices" && typeof data.ip === "string") data.ip = data.ip.trim(); Q.putDoc.run(c, id, JSON.stringify(data)); }
function delDoc(c, id) { Q.delDoc.run(c, id); }
const adminDoc = id => getDoc("admin", id) || {};

/* accounts */
function getUser(id) { const r = Q.getUser.get(String(id)); return r ? parse(r.data) : null; }
function findUser(username) { const r = Q.findUser.get(String(username || "").trim()); return r ? parse(r.data) : null; }
function listUsers() { return Q.listUsers.all().map(r => parse(r.data)); }
function userCount() { return Q.countUsers.get().n; }
function saveUser(u) { const { _token, ...data } = u; Q.putUser.run(data.id, data.username, JSON.stringify(data)); }

/* first start after upgrading: import the old db.json once */
(function importLegacy() {
  if (!fs.existsSync(LEGACY_JSON) || Q.getMeta.get("imported_json")) return;
  if (Q.countUsers.get().n || db.prepare("SELECT COUNT(*) AS n FROM docs").get().n) return;
  const old = JSON.parse(fs.readFileSync(LEGACY_JSON, "utf8"));
  tx(() => {
    for (const [c, docs] of Object.entries(old.collections || {}))
      if (!RESERVED.has(c) && docs && typeof docs === "object") for (const [id, d] of Object.entries(docs)) if (!RESERVED.has(id) && d && typeof d === "object") putDoc(c, id, d);
    for (const u of Object.values(old.users || {})) if (u && u.id && u.username) Q.putUser.run(u.id, u.username, JSON.stringify(u));
    for (const [k, v] of Object.entries(old.sessions || {})) if (v && v.v === 2 && /^[a-f0-9]{64}$/.test(k)) Q.putSession.run(k, v.userId, v.expires);
    Q.putMeta.run("imported_json", new Date().toISOString());
  });
  fs.renameSync(LEGACY_JSON, LEGACY_JSON + ".imported");
  console.log(`Imported ${db.prepare("SELECT COUNT(*) AS n FROM docs").get().n} records and ${userCount()} accounts from db.json (kept as db.json.imported).`);
})();

/* a snapshot of the database each time the server starts (last 20) */
(function startupBackup() {
  if (!userCount() && !db.prepare("SELECT COUNT(*) AS n FROM docs").get().n) return;
  const stamp = new Date().toISOString().replace(/[:.]/g, "-");
  const target = path.join(BACKUP_DIR, `db-${stamp}.sqlite`);
  db.exec(`VACUUM INTO '${target.replace(/'/g, "''")}'`);
  const old = fs.readdirSync(BACKUP_DIR).filter(f => /^db-.*\.(sqlite|json)$/.test(f)).sort();
  old.slice(0, Math.max(0, old.length - 20)).forEach(f => fs.unlinkSync(path.join(BACKUP_DIR, f)));
})();

/* ------------------------------------------------------------------ change log
   Who changed what, and when. Kept for CHANGELOG_DAYS (default 365). Images (logos) are left out. */
const FIELD_LABEL = { cellular: "Cellular connection", ip: "IP", port: "Port", name: "Device", type: "Type", mac: "MAC", notes: "Notes", street1: "Street 1", street2: "Street 2",
  number: "Intersection ID", atmsId: "ATMS Station ID", atmsPort: "ATMS Port", bannerColor: "Banner color", tag: "Label", lat: "Latitude", lon: "Longitude", range: "IP range", types: "Device types" };
const SKIP_FIELDS = new Set(["created", "updated", "id"]);
const where = d => d && (d.street1 || d.street2) ? ` at ${d.street1 || "?"} & ${d.street2 || "?"}` : "";
const show = v => v === undefined || v === null || v === "" ? "(blank)" : Array.isArray(v) ? v.join(", ") : typeof v === "object" ? "…" : String(v).length > 60 ? String(v).slice(0, 57) + "…" : String(v);
function stripImages(v) {
  if (!v || typeof v !== "object") return v;
  if (Array.isArray(v)) return v.map(stripImages);
  const o = {};
  for (const [k, x] of Object.entries(v)) o[k] = typeof x === "string" && x.startsWith("data:") ? `[image, ${Math.round(x.length / 1365)} KB]` : stripImages(x);
  return o;
}
function flatCustom(d) {
  if (!d || !d.custom || typeof d.custom !== "object") return d;
  const labels = Object.fromEntries((adminDoc("fields").list || []).map(f => [f.id, f.label]));
  const { custom, ...rest } = d;
  for (const [k, v] of Object.entries(custom)) rest[labels[k] || k] = v;
  return rest;
}
function diffFields(before, after) {
  before = flatCustom(before); after = flatCustom(after);
  const keys = [...new Set([...Object.keys(before || {}), ...Object.keys(after || {})])].filter(k => !SKIP_FIELDS.has(k));
  const out = [];
  for (const k of keys) {
    const a = before?.[k], b = after?.[k];
    if (JSON.stringify(a) === JSON.stringify(b)) continue;
    if ((typeof a === "string" && a.startsWith("data:")) || (typeof b === "string" && b.startsWith("data:"))) { out.push(`${FIELD_LABEL[k] || k} image ${b ? "changed" : "removed"}`); continue; }
    if ((a && typeof a === "object" && !Array.isArray(a)) || (b && typeof b === "object" && !Array.isArray(b))) { out.push(`${FIELD_LABEL[k] || k} changed`); continue; }
    out.push(`${FIELD_LABEL[k] || k}: ${show(a)} → ${show(b)}`);
  }
  return out;
}
function describeChange(c, before, after, id) {
  const d = after || before || {};
  const verb = !before ? "Added" : !after ? "Removed" : "Changed";
  let what;
  switch (c) {
    case "devices": what = `device ${d.name || "(unnamed)"} (${d.ip ? d.ip + (d.port ? ":" + d.port : "") : "no IP"})${where(d)}`; break;
    case "intersections": what = `intersection ${d.street1 || "?"} & ${d.street2 || "?"}${d.number ? ` [${d.number}]` : ""}`; break;
    case "pools": what = `IP pool ${d.name || ""}${d.range ? ` (${d.range})` : ""}`; break;
    case "deviceOptions": what = `“${d.name || ""}” in the Device list`; break;
    case "admin": what = ({ config: "role privileges", branding: "customization (icon, banner color)", settings: "settings", fields: "custom device fields" })[id] || "admin settings"; break;
    case "members": what = `member ${d.name || d.email || ""}`; break;
    case "files": what = `file “${d.name || ""}”${d.label ? ` at ${d.label}` : ""}`; break;
    default: what = `${c} record`;
  }
  if (c === "admin" && id === "fields") {
    const a = Array.isArray(before?.list) ? before.list : [], b = Array.isArray(after?.list) ? after.list : [];
    const byId = l => Object.fromEntries(l.filter(f => f && f.id).map(f => [f.id, f]));
    const A = byId(a), B = byId(b), notes = [];
    for (const f of b) if (f && !A[f.id]) notes.push(`added “${f.label}”`);
    for (const f of a) if (f && !B[f.id]) notes.push(`removed “${f.label}”`);
    for (const f of b) if (f && A[f.id] && JSON.stringify(A[f.id]) !== JSON.stringify(f)) notes.push(A[f.id].label !== f.label ? `renamed “${A[f.id].label}” to “${f.label}”` : `changed “${f.label}”`);
    if (!notes.length && a.map(f => f?.id).join() !== b.map(f => f?.id).join()) notes.push("changed the order");
    return `Custom device fields: ${notes.join("; ") || "no change"}`;
  }
  if (!before || !after) return `${verb} ${what}`;
  const diffs = diffFields(before, after);
  return `${verb} ${what}${diffs.length ? " — " + diffs.join("; ") : ""}`;
}
/* a date in the server's time zone (TZ), e.g. 2026-11-11 — not UTC */
function localDate(d) { const z = n => String(n).padStart(2, "0"); return `${d.getFullYear()}-${z(d.getMonth() + 1)}-${z(d.getDate())}`; }
/* "Safari on iPhone", "Chrome on Windows"… from the browser's user-agent */
function deviceName(req) {
  const ua = String(req.headers["user-agent"] || "");
  const os = /iPhone/.test(ua) ? "iPhone" : /iPad/.test(ua) ? "iPad" : /Android/.test(ua) ? "Android" : /Windows/.test(ua) ? "Windows" : /Mac OS X|Macintosh/.test(ua) ? "Mac" : /CrOS/.test(ua) ? "ChromeOS" : /Linux/.test(ua) ? "Linux" : "";
  const br = /Edg\//.test(ua) ? "Edge" : /CriOS|Chrome\//.test(ua) ? "Chrome" : /FxiOS|Firefox\//.test(ua) ? "Firefox" : /Safari\//.test(ua) ? "Safari" : /curl|wget/i.test(ua) ? "script" : "";
  return [br, os].filter(Boolean).join(" on ") || "unknown device";
}
function logChange(u, action, c, id, summary, before, after) {
  try {
    Q.addLog.run(new Date().toISOString(), u?.id || null, u?.username || "(system)", action, c || null, id || null, String(summary).slice(0, 2000),
      before === undefined || before === null ? null : JSON.stringify(stripImages(before)),
      after === undefined || after === null ? null : JSON.stringify(stripImages(after)));
  } catch (e) { console.error("change log:", e.message); }
}
const pruneLog = () => Q.pruneLog.run(new Date(Date.now() - CHANGELOG_DAYS * 864e5).toISOString());
pruneLog(); setInterval(pruneLog, 6 * 3600e3);
function exportCollections() {
  const out = {};
  for (const r of Q.allDocs.iterate()) (out[r.coll] ||= {})[r.id] = parse(r.data);
  return out;
}

function shutdown() { try { db.close(); } catch {} process.exit(0); }
process.on("SIGTERM", shutdown);
process.on("SIGINT", shutdown);

/* ------------------------------------------------------------------ files */
function cleanFileName(n) {
  const t = String(n || "").normalize("NFC").replace(/[\u0000-\u001f\u007f/\\]+/g, " ").replace(/\s+/g, " ").trim().replace(/^\.+/, "");
  return (t || "file").slice(0, 200);
}
const fmtSize = n => n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(0)} KB` : `${(n / 1048576).toFixed(1)} MB`;
// shown in the browser: photos, PDFs, videos, plain text. Everything else is downloaded, never run.
const INLINE_TYPES = /^(image\/(jpeg|png|gif|webp|avif|bmp)|application\/pdf|video\/(mp4|webm|quicktime)|audio\/(mpeg|mp4|wav|ogg)|text\/plain)$/;
function serveFile(req, res, file, meta, forceDownload) {
  const stat = fs.statSync(file), inline = !forceDownload && INLINE_TYPES.test(meta.type);
  const type = inline ? meta.type + (meta.type === "text/plain" ? "; charset=utf-8" : "") : (/(html|xml|svg|javascript)/i.test(meta.type) ? "application/octet-stream" : meta.type || "application/octet-stream");
  const ascii = meta.name.replace(/[^\x20-\x7e]/g, "_").replace(/["\\]/g, "_");
  const headers = {
    "Content-Type": type,
    "Content-Disposition": `${inline ? "inline" : "attachment"}; filename="${ascii}"; filename*=UTF-8''${encodeURIComponent(meta.name)}`,
    "X-Content-Type-Options": "nosniff",
    "Content-Security-Policy": "sandbox; default-src 'none'; img-src 'self'; media-src 'self'; style-src 'unsafe-inline'",
    "Cache-Control": "private, max-age=86400",
    "Accept-Ranges": "bytes",
  };
  const range = /^bytes=(\d*)-(\d*)$/.exec(req.headers.range || "");
  if (range && (range[1] || range[2])) {
    let start = range[1] ? +range[1] : stat.size - +range[2], end = range[1] && range[2] ? Math.min(+range[2], stat.size - 1) : stat.size - 1;
    if (start < 0) start = 0;
    if (start >= stat.size || start > end) { res.writeHead(416, { "Content-Range": `bytes */${stat.size}` }); return res.end(); }
    res.writeHead(206, { ...headers, "Content-Range": `bytes ${start}-${end}/${stat.size}`, "Content-Length": end - start + 1 });
    return fs.createReadStream(file, { start, end }).pipe(res);
  }
  res.writeHead(200, { ...headers, "Content-Length": stat.size });
  if (req.method === "HEAD") return res.end();
  fs.createReadStream(file).pipe(res);
}

/* files with this label are kept on devices that have offline access turned on; a file named like it gets the label when uploaded */
const LAYOUT_TAG = "detector-layout", LAYOUT_NAME = /detector[-_ ]?layout/i;

/* ------------------------------------------------------------------ roles */
const PERMS = ["devices.add","devices.edit","devices.remove","inters.add","inters.edit","inters.remove","devlist.manage","pools.manage"];
const DEFAULT_ROLES = {
  admin: Object.fromEntries(PERMS.map(p => [p, true])),
  technician: { "devices.add":true,"devices.edit":true,"devices.remove":false,"inters.add":true,"inters.edit":true,"inters.remove":false,"devlist.manage":false,"pools.manage":false },
  viewer: {},
};
const ROLES = ["admin", "technician", "viewer"];
const ROLE_LABEL = { admin: "Admin", technician: "Technician", viewer: "Viewer" };
function rolePerms(role) {
  if (role === "admin") return DEFAULT_ROLES.admin;
  const cfg = adminDoc("config");
  return { ...DEFAULT_ROLES[role] || {}, ...(cfg.roles?.[role]?.perms || {}) };
}
function userRole(u) { return u.owner ? "admin" : (ROLES.includes(u.role) ? u.role : "viewer"); }
function can(u, perm) { return userRole(u) === "admin" || !!rolePerms(userRole(u))[perm]; }
function canWriteAny(u) { const r = userRole(u); return r === "admin" || PERMS.some(p => rolePerms(r)[p]); }

/* ------------------------------------------------------------------ passwords & sessions */
function hashPassword(pw, salt = crypto.randomBytes(16).toString("hex")) {
  const hash = crypto.scryptSync(String(pw), salt, 64).toString("hex");
  return { salt, hash };
}
function checkPassword(u, pw) {
  const { hash } = hashPassword(pw, u.salt);
  return crypto.timingSafeEqual(Buffer.from(hash, "hex"), Buffer.from(u.hash, "hex"));
}
function validPassword(pw) { return typeof pw === "string" && pw.length >= 8; }
const publicUser = u => ({ id: u.id, username: u.username, name: u.name || "", email: u.email || "", role: userRole(u), owner: !!u.owner, disabled: !!u.disabled, mustChange: !!u.mustChange, created: u.created, lastLogin: u.lastLogin || null });
function checkLogin(username, pw) { const u = findUser(username); const ok = checkPassword(u || DUMMY, String(pw || "")); return u && ok ? u : null; }
const tokenKey = t => crypto.createHash("sha256").update(t).digest("hex");   // the database never holds a usable sign-in token
function newSession(u) {
  const token = crypto.randomBytes(32).toString("hex");
  Q.putSession.run(tokenKey(token), u.id, Date.now() + SESSION_DAYS * 864e5);
  u.lastLogin = new Date().toISOString(); saveUser(u);
  return token;
}
function sessionUser(req) {
  const m = /(?:^|;\s*)iid_session=([a-f0-9]{64})/.exec(req.headers.cookie || "");
  if (!m) return null;
  const key = tokenKey(m[1]);
  const s = Q.getSession.get(key);
  if (!s || s.expires < Date.now()) { if (s) Q.delSession.run(key); return null; }
  const u = getUser(s.user_id);
  if (!u || u.disabled) return null;
  return Object.assign(u, { _token: key });
}
const viaHttps = req => !!req.socket.encrypted || String(req.headers["x-forwarded-proto"] || "").split(",")[0].trim().toLowerCase() === "https";
function cookie(req, token, maxAge) {
  const secure = COOKIE_SECURE === "always" || (COOKIE_SECURE === "auto" && viaHttps(req));
  return `iid_session=${token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAge}${secure ? "; Secure" : ""}`;
}
setInterval(() => Q.pruneSessions.run(Date.now()), 3600e3);

// login throttle: 10 failures per 10 minutes per IP+username, 50 per IP across all usernames, and 50 per username across all IPs
const fails = new Map();
const leases = new Map();   // IP-assignment locks, in memory only
function throttled(key, max = 10) { const f = fails.get(key); return f && f.n >= max && Date.now() - f.t < 600e3; }
setInterval(() => { const now = Date.now(); for (const [k, f] of fails) if (now - f.t > 600e3) fails.delete(k); for (const [k, l] of leases) if (l.expires < now) leases.delete(k); }, 600e3);
// behind a proxy, use the address the proxy itself added (the last X-Forwarded-For entry); earlier entries come from the client and can be faked
const clientIp = req => (TRUST_PROXY && String(req.headers["x-forwarded-for"] || "").split(",").map(s => s.trim()).filter(Boolean).pop()) || req.socket.remoteAddress || "";
// equal work whether or not the username exists, so response time doesn't reveal which usernames are real
const DUMMY = hashPassword(crypto.randomBytes(16).toString("hex"));
function failed(key) { const f = fails.get(key) || { n: 0, t: Date.now() }; if (Date.now() - f.t > 600e3) { f.n = 0; f.t = Date.now(); } f.n++; fails.set(key, f); }

// first admin from environment, if provided and no users exist
if (!userCount() && process.env.ADMIN_USERNAME && process.env.ADMIN_PASSWORD) {
  const id = "u_" + crypto.randomBytes(8).toString("hex");
  saveUser({ id, username: process.env.ADMIN_USERNAME.trim(), name: process.env.ADMIN_NAME || "Administrator", owner: true, role: "admin", mustChange: true, created: new Date().toISOString(), ...hashPassword(process.env.ADMIN_PASSWORD) });
  logChange(null, "account", "users", id, `Created owner account ${process.env.ADMIN_USERNAME.trim()} (from settings)`);
  console.log(`Created owner account "${process.env.ADMIN_USERNAME}" from environment.`);
}


/* ------------------------------------------------------------------ push notifications
   Web Push with no dependencies: VAPID (RFC 8292) and payload encryption (RFC 8291, aes128gcm).
   Installed apps ask once for permission and sign their device up; nothing is sent yet except the
   Account screen's test. Later features call pushTo(userIds or null, { title, body, url, tag }). */
const PUSH_SUBJECT = process.env.PUSH_CONTACT || "https://github.com/jrl1644/Traffic-IP";
const b64u = b => Buffer.from(b).toString("base64url");
const fromB64u = s => Buffer.from(String(s), "base64url");
// only real browser push services, so nobody can point the server at other addresses
const PUSH_HOSTS = [/(^|\.)push\.apple\.com$/, /^fcm\.googleapis\.com$/, /^android\.googleapis\.com$/, /(^|\.)push\.services\.mozilla\.com$/, /(^|\.)notify\.windows\.com$/];
function pushEndpointOk(endpoint) {
  let x; try { x = new URL(String(endpoint)); } catch { return false; }
  if (process.env.PUSH_ALLOW_ANY_ENDPOINT === "1") return /^https?:$/.test(x.protocol);   // tests only
  return x.protocol === "https:" && PUSH_HOSTS.some(re => re.test(x.hostname));
}
function vapidKeys() {
  const have = Q.getMeta.get("vapid"); if (have) return JSON.parse(have.value);
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const jwk = privateKey.export({ format: "jwk" }), pub = b64u(publicKey.export({ format: "der", type: "spki" }).subarray(-65));
  const keys = { pub, priv: jwk.d }; Q.putMeta.run("vapid", JSON.stringify(keys)); return keys;
}
function vapidHeader(endpoint) {
  const { pub, priv } = vapidKeys(), pk = fromB64u(pub);
  const key = crypto.createPrivateKey({ format: "jwk", key: { kty: "EC", crv: "P-256", d: priv, x: b64u(pk.subarray(1, 33)), y: b64u(pk.subarray(33, 65)) } });
  const head = b64u(JSON.stringify({ typ: "JWT", alg: "ES256" }));
  const body = b64u(JSON.stringify({ aud: new URL(endpoint).origin, exp: Math.floor(Date.now() / 1000) + 12 * 3600, sub: PUSH_SUBJECT }));
  const sig = crypto.sign("sha256", Buffer.from(head + "." + body), { key, dsaEncoding: "ieee-p1363" });
  return `vapid t=${head}.${body}.${b64u(sig)}, k=${pub}`;
}
const hmac = (key, data) => crypto.createHmac("sha256", key).update(data).digest();
function pushEncrypt(sub, text) {
  const uaPublic = fromB64u(sub.p256dh), authSecret = fromB64u(sub.auth);
  const ecdh = crypto.createECDH("prime256v1"), asPublic = ecdh.generateKeys(), shared = ecdh.computeSecret(uaPublic);
  const ikm = hmac(hmac(authSecret, shared), Buffer.concat([Buffer.from("WebPush: info\0"), uaPublic, asPublic, Buffer.from([1])]));
  const salt = crypto.randomBytes(16), prk = hmac(salt, ikm);
  const cek = hmac(prk, Buffer.from("Content-Encoding: aes128gcm\0\x01")).subarray(0, 16);
  const nonce = hmac(prk, Buffer.from("Content-Encoding: nonce\0\x01")).subarray(0, 12);
  const cipher = crypto.createCipheriv("aes-128-gcm", cek, nonce);
  const sealed = Buffer.concat([cipher.update(Buffer.concat([Buffer.from(text), Buffer.from([2])])), cipher.final(), cipher.getAuthTag()]);
  const header = Buffer.alloc(21); salt.copy(header, 0); header.writeUInt32BE(4096, 16); header[20] = asPublic.length;
  return Buffer.concat([header, asPublic, sealed]);
}
async function pushSend(sub, message) {
  if (!pushEndpointOk(sub.endpoint)) return { gone: true };
  try {
    const r = await fetch(sub.endpoint, { method: "POST", signal: AbortSignal.timeout(15000), body: pushEncrypt(sub, JSON.stringify(message)),
      headers: { "content-type": "application/octet-stream", "content-encoding": "aes128gcm", ttl: String(12 * 3600), urgency: "normal", authorization: vapidHeader(sub.endpoint) } });
    if (r.status === 404 || r.status === 410) return { gone: true };
    if (!r.ok) return { error: `push service ${r.status}: ${(await r.text()).slice(0, 200)}` };
    return { ok: true };
  } catch (e) { return { error: e.message }; }
}
// send to some users (array of ids) or everyone signed up (null); drops devices whose browser unsubscribed
async function pushTo(userIds, message) {
  const subs = userIds ? userIds.flatMap(id => Q.userSubs.all(id)) : Q.allSubs.all();
  const results = await Promise.all(subs.map(s => pushSend(s, { url: "/", ...message })));
  subs.forEach((s, i) => { if (results[i].gone) Q.delSub.run(s.endpoint); });
  return results;
}

/* ------------------------------------------------------------------ ping checks
   Admins turn this on under Settings. The server pings every device IP with the system
   "ping" command (never through a shell; the address is validated first) and tells every
   open page the results. Nothing is stored: results live in memory. */
const PING_BIN = process.env.PING_BIN || "ping";
const PING_CONCURRENCY = Math.max(1, Math.min(64, parseInt(process.env.PING_CONCURRENCY || "16", 10)));
const ping = { results: {}, lastRun: null, running: false, available: null, error: "", timer: null, manualAt: 0 };
function pingSettings() {
  const st = adminDoc("settings").ping || {};
  return {
    enabled: !!st.enabled,
    intervalSec: Math.min(3600, Math.max(30, parseInt(st.intervalSec, 10) || 60)),
    timeoutSec: Math.min(10, Math.max(1, parseInt(st.timeoutSec, 10) || 1)),
  };
}
function pingOne(ip, timeoutSec) {
  return new Promise(resolve => {
    if (!net.isIP(ip)) return resolve({ ok: false, error: "not an IP address" });
    const args = ["-n", "-c", "1", "-W", String(timeoutSec), ip];
    execFile(PING_BIN, args, { timeout: (timeoutSec + 2) * 1000, windowsHide: true }, (e, out, errOut) => {
      const text = String(out || "") + String(errOut || "");
      const m = text.match(/time[=<]\s*([\d.]+)\s*ms/i);
      if (!e) return resolve({ ok: true, rttMs: m ? parseFloat(m[1]) : null });
      if (e.code === "ENOENT") return resolve({ ok: false, fatal: "The ping command isn't installed on this server." });
      if (/permission|not permitted|socket: Operation/i.test(text)) return resolve({ ok: false, fatal: "This server isn't allowed to send pings. " + text.trim().split("\n").pop() });
      resolve({ ok: false });
    });
  });
}
function pingPayload() {
  const st = pingSettings();
  return { type: "ping", enabled: st.enabled, intervalSec: st.intervalSec, timeoutSec: st.timeoutSec, available: ping.available, error: ping.error, running: ping.running, lastRun: ping.lastRun, results: ping.results };
}
async function runPings() {
  if (ping.running) return;
  const st = pingSettings();
  const ips = Q.deviceIps.all().map(r => String(r.ip || "").trim()).filter(ip => net.isIP(ip));
  ping.running = true; broadcast({ ...pingPayload() });
  const results = {}; let i = 0, fatal = "";
  async function worker() { while (i < ips.length && !fatal) { const ip = ips[i++]; const r = await pingOne(ip, st.timeoutSec); if (r.fatal) { fatal = r.fatal; break; } results[ip] = { ok: r.ok, rttMs: r.rttMs ?? null, at: Date.now() }; } }
  await Promise.all(Array.from({ length: Math.min(PING_CONCURRENCY, ips.length || 1) }, worker));
  ping.running = false;
  if (fatal) { ping.available = false; ping.error = fatal; ping.results = {}; console.warn("Ping checks unavailable: " + fatal); }
  else { ping.available = true; ping.error = ""; ping.results = results; ping.lastRun = new Date().toISOString(); }
  broadcast(pingPayload());
}
function schedulePings(delayMs) {
  clearTimeout(ping.timer);
  const st = pingSettings();
  if (!st.enabled) { if (Object.keys(ping.results).length || ping.lastRun) { ping.results = {}; ping.lastRun = null; broadcast(pingPayload()); } return; }
  ping.timer = setTimeout(async () => { await runPings(); schedulePings(pingSettings().intervalSec * 1000); }, delayMs ?? 0);
}

/* ------------------------------------------------------------------ live updates (Server-Sent Events) */
const clients = new Set();
function broadcast(evt) {
  const msg = `data: ${JSON.stringify(evt)}\n\n`;
  for (const c of clients) { try { c.res.write(msg); } catch {} }
}
// close a live stream whose sign-in has ended (signed out, expired, password reset, account disabled or deleted)
function streamValid(c) { const s = Q.getSession.get(c.token); if (!s || s.expires < Date.now()) return false; const u = getUser(s.user_id); return !!u && !u.disabled && !u.mustChange; }
function endStream(c) { clients.delete(c); try { c.res.end(); } catch {} }
// heartbeat every 25 s: keeps proxies from closing the stream, and tells the page it's still in sync ("last synced")
setInterval(() => { for (const c of clients) { if (!streamValid(c)) { endStream(c); continue; } try { c.res.write(`data: {"type":"hb"}\n\n`); } catch {} } }, 25000);
// sign out live streams of a user who was disabled/deleted or changed role
function kickUser(userId) { for (const c of clients) if (c.userId === userId) { try { c.res.write(`data: ${JSON.stringify({ type: "reload" })}\n\n`); } catch {} endStream(c); } }

/* ------------------------------------------------------------------ write rules (enforced here, not just in the browser) */
const samePair = ([a, b], [x, y]) => (x === a && y === b) || (x === b && y === a);
// is the intersection with these (normalized) streets set to Cellular connection?
function interCellular(pair) {
  for (const r of Q.interDocs.all()) { const d = parse(r.data); if (d && samePair(pair, [normStreet(d.street1), normStreet(d.street2)])) return d.cellular === true; }
  return false;
}
const normStreet = s => String(s || "").replace(/"/g, "").replace(/\s+/g, " ").trim().toLowerCase();
function writeAllowed(u, c, id, kind /* create|update|delete */) {
  const map = {
    devices: { create: "devices.add", update: "devices.edit", delete: "devices.remove" },
    intersections: { create: "inters.add", update: "inters.edit", delete: "inters.remove" },
    pools: "pools.manage", deviceOptions: "devlist.manage",
  };
  if (c === "admin" || c === "members") return userRole(u) === "admin";
  // file records are created and removed through /api/files; the only edits are moving them when an intersection is renamed and the detector-layout label
  if (c === "files") return kind === "update" && can(u, "inters.edit");
  if (c === "locks") return canWriteAny(u);
  const m = map[c];
  if (!m) return userRole(u) === "admin";
  if (typeof m === "string") return can(u, m);
  if (can(u, m[kind])) return true;
  // renaming an intersection replaces its record: allow removing the old record
  // with "edit" rights once no device still points at it
  if (c === "intersections" && kind === "delete" && can(u, "inters.edit")) {
    const doc = getDoc("intersections", id); if (!doc) return true;
    const a = normStreet(doc.street1), b = normStreet(doc.street2);
    return !Q.deviceStreets.all().some(d => { const x = normStreet(d.s1), y = normStreet(d.s2); return (x === a && y === b) || (x === b && y === a); });
  }
  return false;
}
function validate(c, id, data, before) {
  if (!data || typeof data !== "object" || Array.isArray(data)) return "Body must be an object.";
  if (c === "devices") {
    const ip = String(data.ip || "").trim();
    if (!ip) return "A device needs an IP address.";
    data.ip = ip;                                                   // stored trimmed, so the IP index matches exactly
    // optional port; none means the default 80. A port that was typed (even 80) is kept, so it can be shown.
    if (data.port === undefined || data.port === null || String(data.port).trim() === "") delete data.port;
    else {
      const n = Number(String(data.port).trim());
      if (!/^\d{1,5}$/.test(String(data.port).trim()) || n < 1 || n > 65535) return "Port must be a number from 1 to 65535.";
      data.port = String(n);
    }
    // devices may share an IP only on different ports (no port = port 80)
    const port = data.port || "80";
    const taken = Q.ipUsers.all(ip, id).find(r => (String(parse(r.data)?.port || "") || "80") === port);
    if (taken) return { conflict: `${ip}${data.port ? ":" + data.port : ""} is already used by “${parse(taken.data)?.name || "another device"}”. Devices can share an IP only on different ports.` };
    // sharing an IP (on different ports) is only for devices at one intersection set to Cellular connection.
    // Checked when the IP or port is new or changed, so renaming or merging an intersection still moves its devices.
    const changed = !before || String(before.ip || "").trim() !== ip || String(before.port || "") !== String(data.port || "");
    const others = changed ? Q.ipUsers.all(ip, id).map(r => parse(r.data)).filter(Boolean) : [];
    if (others.length) {
      const here = [normStreet(data.street1), normStreet(data.street2)];
      const away = others.find(o => !samePair(here, [normStreet(o.street1), normStreet(o.street2)]));
      if (away) return { conflict: `IP ${ip} is already used by “${away.name || "another device"}” at another intersection. An IP can be shared only by devices at the same cellular intersection.` };
      if (!interCellular(here)) return { conflict: `IP ${ip} is already used by “${others[0].name || "another device"}”. Devices can share an IP only at an intersection set to Cellular connection.` };
    }
  }
  return null;
}
const SEG_RE = /^[A-Za-z0-9_\-.~:@+]{1,200}$/;
const SEG = { test: v => SEG_RE.test(v) && !RESERVED.has(v) };

/* ------------------------------------------------------------------ http helpers */
function send(res, code, obj, headers = {}) {
  const body = JSON.stringify(obj);
  res.writeHead(code, { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", ...headers });
  res.end(body);
}
const err = (res, code, errCode, message) => send(res, code, { error: { code: errCode, message } });
function readBody(req, limit = MAX_BODY) {
  return new Promise((resolve, reject) => {
    let size = 0; const chunks = [];
    req.on("data", ch => { size += ch.length; if (size > limit) { reject(new Error("too large")); req.destroy(); } else chunks.push(ch); });
    req.on("end", () => { try { resolve(chunks.length ? JSON.parse(Buffer.concat(chunks).toString("utf8")) : {}); } catch { reject(new Error("bad json")); } });
    req.on("error", reject);
  });
}
const SECURITY_HEADERS = {
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "same-origin",
  "X-Frame-Options": "SAMEORIGIN",
  "Permissions-Policy": "camera=(self), microphone=(), geolocation=(), payment=()",
  // only this server's own code runs; fonts from Google; images only from the page itself
  "Content-Security-Policy": "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data: blob:; connect-src 'self' https://overpass-api.de; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'self'",
};
const MIME = { ".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8", ".svg": "image/svg+xml", ".png": "image/png", ".ico": "image/x-icon", ".json": "application/json" };
function serveStatic(req, res, urlPath) {
  let p = urlPath === "/" ? "/index.html" : urlPath;
  let decoded; try { decoded = decodeURIComponent(p); } catch { res.writeHead(400); return res.end("Bad request"); }
  const file = path.resolve(PUBLIC_DIR, "." + decoded);
  if (!file.startsWith(PUBLIC_DIR + path.sep) || !fs.existsSync(file) || !fs.statSync(file).isFile()) { res.writeHead(404); return res.end("Not found"); }
  const st = fs.statSync(file), page = decoded === "/index.html";
  // the page's icon links carry the icon's version, so phones (and proxies) fetch a new home-screen icon when it changes
  const iconTag = page ? encodeURIComponent(currentIcon().tag) : "";
  const etag = `"${st.size.toString(36)}-${Math.floor(st.mtimeMs).toString(36)}${page ? "-" + crypto.createHash("sha1").update(iconTag).digest("hex").slice(0, 6) : ""}"`;
  // the page and its scripts: browsers check every time, and shared caches (proxies, CDNs) must not keep them
  const headers = { "Content-Type": MIME[path.extname(file)] || "application/octet-stream", "Cache-Control": page || /\.(js|html)$/.test(file) ? "no-cache, private" : "no-cache", ETag: etag, ...SECURITY_HEADERS };
  if (String(req.headers["if-none-match"] || "").replace(/^W\//, "") === etag) { res.writeHead(304, headers); return res.end(); }
  res.writeHead(200, headers);
  // scripts carry the app version, so a proxy or browser can never hand out an old copy after an update
  if (page) return res.end(fs.readFileSync(file, "utf8")
    .replace(/href="\/(favicon\.png|apple-touch-icon\.png|manifest\.webmanifest)"/g, (_, f) => `href="/${f}?v=${iconTag}"`)
    .replace(/src="\/(standalone\.js|offline\.js)"/g, (_, f) => `src="/${f}?v=${encodeURIComponent(VERSION)}"`));
  fs.createReadStream(file).pipe(res);
}

/* ------------------------------------------------------------------ app icon (tabs, bookmarks, home screen)
   The custom icon's square version (made in the browser at upload) if there is one, otherwise the built-in icon. */
const ICON_PATHS = new Set(["/favicon.ico", "/favicon.png", "/apple-touch-icon.png", "/apple-touch-icon-precomposed.png", "/icon-192.png", "/icon-512.png"]);
const DEFAULT_ICON = fs.readFileSync(path.join(PUBLIC_DIR, "default-icon.png"));
const DEFAULT_ICON_TAG = "default-" + crypto.createHash("sha1").update(DEFAULT_ICON).digest("hex").slice(0, 8);   // changes when the picture does
const bannerColor = () => { const c = adminDoc("branding").bannerColor; return /^#[0-9a-f]{6}$/i.test(String(c || "")) ? c : ""; };
function currentIcon() {
  const b = adminDoc("branding");
  const m = typeof b.icon === "string" && b.icon.match(/^data:(image\/(?:png|jpeg|webp));base64,([A-Za-z0-9+/=]+)$/);
  return m ? { type: m[1], body: Buffer.from(m[2], "base64"), tag: String(b.updated || "") } : { type: "image/png", body: DEFAULT_ICON, tag: DEFAULT_ICON_TAG };
}
function serveIcon(req, res) {
  const ic = currentIcon();
  const etag = '"' + crypto.createHash("sha1").update(ic.body).digest("hex").slice(0, 16) + '"';
  if (req.headers["if-none-match"] === etag) { res.writeHead(304, { ETag: etag }); return res.end(); }
  res.writeHead(200, { "Content-Type": ic.type, "Content-Length": ic.body.length, "Cache-Control": "no-cache", ETag: etag, "X-Content-Type-Options": "nosniff" });
  res.end(ic.body);
}
function serveManifest(req, res) {
  const v = encodeURIComponent(currentIcon().tag), type = currentIcon().type;
  const body = JSON.stringify({
    name: "Traffic-IP", short_name: "Traffic-IP", start_url: "/", scope: "/", display: "standalone",
    background_color: "#f4f5f2", theme_color: bannerColor() || "#0b5394",
    icons: [{ src: `/icon-192.png?v=${v}`, sizes: "192x192", type, purpose: "any" }, { src: `/icon-512.png?v=${v}`, sizes: "512x512", type, purpose: "any" }],
  });
  res.writeHead(200, { "Content-Type": "application/manifest+json", "Cache-Control": "no-cache", "X-Content-Type-Options": "nosniff" });
  res.end(body);
}

/* ------------------------------------------------------------------ routes */
const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, "http://x");
  const p = url.pathname;
  try {
    if (ICON_PATHS.has(p)) return serveIcon(req, res);
    if (p === "/manifest.webmanifest") return serveManifest(req, res);
    if (!p.startsWith("/api/")) return serveStatic(req, res, p);
    if (p === "/api/health") return send(res, 200, { ok: true, version: VERSION });
    // the logo is public so the sign-in screen can show it (nothing else is readable before signing in)
    if (p === "/api/branding" && req.method === "GET") {
      const logo = adminDoc("branding").logo;
      return send(res, 200, { logo: typeof logo === "string" && logo.startsWith("data:image/") ? logo : "", bannerColor: bannerColor() });
    }

    // all state-changing API calls must come from the app itself (blocks cross-site form posts)
    if (req.method !== "GET" && req.headers["x-requested-with"] !== "iid") return err(res, 403, "forbidden", "Bad request origin.");

    /* --- session --- */
    if (p === "/api/session" && req.method === "GET") {
      const u = sessionUser(req);
      return send(res, 200, { needsSetup: !userCount(), user: u ? { ...publicUser(u), perms: rolePerms(userRole(u)), canWrite: canWriteAny(u) } : null });
    }
    if (p === "/api/setup" && req.method === "POST") {
      if (userCount()) return err(res, 409, "conflict", "Setup is already done.");
      const b = await readBody(req);
      if (!String(b.username || "").trim()) return err(res, 400, "invalid_argument", "Choose a username.");
      if (!validPassword(b.password)) return err(res, 400, "invalid_argument", "Passwords need at least 8 characters.");
      const id = "u_" + crypto.randomBytes(8).toString("hex");
      const u = { id, username: String(b.username).trim(), name: String(b.name || "").trim(), email: String(b.email || "").trim(), owner: true, role: "admin", created: new Date().toISOString(), ...hashPassword(b.password) };
      saveUser(u); const t = newSession(u);
      logChange(u, "login", null, null, `${u.username} signed in (first start) · ${clientIp(req)} · ${deviceName(req)}`);
      logChange(u, "account", "users", id, `Created owner account ${u.username}`);
      return send(res, 200, { ok: true }, { "Set-Cookie": cookie(req, t, SESSION_DAYS * 86400) });
    }
    if (p === "/api/login" && req.method === "POST") {
      const b = await readBody(req);
      const ip = clientIp(req), key = ip + "|" + String(b.username || "").toLowerCase();
      const ukey = "user|" + String(b.username || "").trim().toLowerCase().slice(0, 100);
      if (throttled(key) || throttled("ip|" + ip, 50) || throttled(ukey, 50)) return err(res, 429, "resource_exhausted", "Too many attempts. Try again in 10 minutes.");
      const u = checkLogin(b.username, b.password);
      const who = String(b.username || "").trim().slice(0, 60);
      if (!u) { failed(key); failed("ip|" + ip); failed(ukey); logChange({ username: who || "(blank)" }, "login_failed", null, null, `Failed sign-in for “${who}” — wrong username or password · ${ip} · ${deviceName(req)}`); return err(res, 401, "unauthenticated", "Wrong username or password."); }
      if (u.disabled) { logChange(u, "login_failed", null, null, `Failed sign-in for ${u.username} — account is disabled · ${ip} · ${deviceName(req)}`); return err(res, 403, "forbidden", "This account is disabled. Ask an admin."); }
      fails.delete(key);
      logChange(u, "login", null, null, `${u.username} signed in · ${ip} · ${deviceName(req)}`);
      return send(res, 200, { ok: true }, { "Set-Cookie": cookie(req, newSession(u), SESSION_DAYS * 86400) });
    }
    if (p === "/api/logout" && req.method === "POST") {
      const u = sessionUser(req); if (u) { Q.delSession.run(u._token); for (const c of clients) if (c.token === u._token) endStream(c); logChange(u, "logout", null, null, `${u.username} signed out · ${clientIp(req)} · ${deviceName(req)}`); }
      return send(res, 200, { ok: true }, { "Set-Cookie": cookie(req, "", 0) });
    }

    /* --- everything below needs a signed-in user --- */
    const u = sessionUser(req);
    if (!u) return err(res, 401, "unauthenticated", "Please sign in.");
    // an account with a temporary password can do nothing else until its owner picks a new one
    if (u.mustChange && p !== "/api/me/password") return err(res, 403, "password_change_required", "Choose a new password first.");

    if (p === "/api/me/password" && req.method === "POST") {
      const b = await readBody(req);
      const pk = "pw|" + u.id;
      if (throttled(pk)) return err(res, 429, "resource_exhausted", "Too many attempts. Try again in 10 minutes.");
      if (!checkPassword(u, b.current || "")) { failed(pk); return err(res, 400, "invalid_argument", "Your current password is wrong."); }
      if (!validPassword(b.password)) return err(res, 400, "invalid_argument", "Passwords need at least 8 characters.");
      if (String(b.password) === String(b.current || "")) return err(res, 400, "invalid_argument", "Choose a password that's different from the current one.");
      const wasTemp = !!u.mustChange; delete u.mustChange;
      Object.assign(u, hashPassword(b.password)); saveUser(u);
      Q.delUserSessions.run(u.id, u._token);
      for (const c of clients) if (c.userId === u.id && c.token !== u._token) endStream(c);   // other signed-in browsers lose live updates at once
      logChange(u, "account", "users", u.id, wasTemp ? `${u.username} replaced their temporary password` : `${u.username} changed their own password`);
      return send(res, 200, { ok: true });
    }

    if (p === "/api/events" && req.method === "GET") {
      res.writeHead(200, { "Content-Type": "text/event-stream", "Cache-Control": "no-cache", Connection: "keep-alive", "X-Accel-Buffering": "no" });
      res.write("retry: 3000\n\n");
      const c = { res, userId: u.id, token: u._token }; clients.add(c);
      req.on("close", () => clients.delete(c));
      return;
    }

    /* --- push notifications: this device signs up, signs off, or asks for a test --- */
    if (p === "/api/push/key" && req.method === "GET") return send(res, 200, { publicKey: vapidKeys().pub });
    if (p === "/api/push/subscribe" && req.method === "POST") {
      const b = await readBody(req), endpoint = String(b.endpoint || ""), p256dh = String(b.keys?.p256dh || ""), auth = String(b.keys?.auth || "");
      if (!pushEndpointOk(endpoint) || endpoint.length > 1000) return err(res, 400, "invalid_argument", "This browser's notification service isn't supported.");
      if (!/^[A-Za-z0-9_-]{80,100}$/.test(p256dh) || !/^[A-Za-z0-9_-]{16,30}$/.test(auth)) return err(res, 400, "invalid_argument", "That notification sign-up looks broken. Try turning notifications on again.");
      Q.putSub.run(endpoint, u.id, p256dh, auth, new Date().toISOString());
      return send(res, 200, { ok: true, devices: Q.countUserSubs.get(u.id).n });
    }
    if (p === "/api/push/unsubscribe" && req.method === "POST") {
      const b = await readBody(req), s = Q.getSub.get(String(b.endpoint || ""));
      if (s && s.user_id === u.id) Q.delSub.run(s.endpoint);
      return send(res, 200, { ok: true, devices: Q.countUserSubs.get(u.id).n });
    }
    if (p === "/api/push/status" && req.method === "POST") {
      const b = await readBody(req), s = Q.getSub.get(String(b.endpoint || ""));
      return send(res, 200, { thisDevice: !!(s && s.user_id === u.id), devices: Q.countUserSubs.get(u.id).n });
    }
    if (p === "/api/push/test" && req.method === "POST") {
      const b = await readBody(req), s = Q.getSub.get(String(b.endpoint || ""));
      if (!s || s.user_id !== u.id) return err(res, 400, "failed_precondition", "This device isn't signed up for notifications.");
      const r = await pushSend(s, { title: "Traffic-IP", body: "Notifications are working on this device.", tag: "test", url: "/" });
      if (r.gone) { Q.delSub.run(s.endpoint); return err(res, 400, "failed_precondition", "This device's notification sign-up has expired. Turn notifications on again."); }
      if (r.error) return err(res, 502, "unavailable", "The notification service didn't accept it: " + r.error);
      return send(res, 200, { ok: true });
    }

    /* --- ping status (everyone signed in) and "check now" --- */
    if (p === "/api/ping" && req.method === "GET") return send(res, 200, pingPayload());
    if (p === "/api/ping/run" && req.method === "POST") {
      if (!pingSettings().enabled) return err(res, 400, "invalid_argument", "Ping checks are turned off in Settings.");
      if (Date.now() - ping.manualAt < 10000 || ping.running) return send(res, 200, { ok: true, queued: false });
      ping.manualAt = Date.now(); schedulePings(0);
      return send(res, 200, { ok: true, queued: true });
    }

    /* --- users (admins) --- */
    if (p === "/api/users" || p.startsWith("/api/users/")) {
      if (userRole(u) !== "admin") return err(res, 403, "forbidden", "Only admins can manage accounts.");
      const id = p.split("/")[3];
      if (!id && req.method === "GET") return send(res, 200, listUsers().map(publicUser));
      if (!id && req.method === "POST") {
        const b = await readBody(req);
        const username = String(b.username || "").trim();
        if (!/^[A-Za-z0-9._@-]{2,64}$/.test(username)) return err(res, 400, "invalid_argument", "Usernames use letters, numbers and . _ @ - (2–64 characters).");
        if (findUser(username)) return err(res, 409, "conflict", `The username ${username} is taken.`);
        if (!validPassword(b.password)) return err(res, 400, "invalid_argument", "Passwords need at least 8 characters.");
        const nid = "u_" + crypto.randomBytes(8).toString("hex");
        const nu = { id: nid, username, name: String(b.name || "").trim(), email: String(b.email || "").trim(), role: ROLES.includes(b.role) ? b.role : "technician", mustChange: true, created: new Date().toISOString(), ...hashPassword(b.password) };
        saveUser(nu);
        logChange(u, "account", "users", nid, `Created account ${username} (${ROLE_LABEL[nu.role]})`);
        return send(res, 200, publicUser(nu));
      }
      const t = id && SEG.test(id) ? getUser(id) : null;
      if (!t) return err(res, 404, "not_found", "No such account.");
      if (req.method === "PATCH") {
        const b = await readBody(req);
        if (t.owner && (("role" in b && b.role !== "admin") || b.disabled)) return err(res, 400, "invalid_argument", "The owner account is always an active Admin.");
        if (t.owner && t.id !== u.id && ("password" in b || "name" in b || "email" in b)) return err(res, 403, "forbidden", "Only the owner can change the owner account.");
        if (t.id === u.id && b.disabled) return err(res, 400, "invalid_argument", "You can't disable your own account.");
        if ("password" in b && !validPassword(b.password)) return err(res, 400, "invalid_argument", "Passwords need at least 8 characters.");
        if ("role" in b && !ROLES.includes(b.role)) return err(res, 400, "invalid_argument", "Unknown role.");
        const notes = [];
        if ("role" in b && b.role !== userRole(t)) { notes.push(`Changed ${t.username}'s role: ${ROLE_LABEL[userRole(t)]} → ${ROLE_LABEL[b.role]}`); t.role = b.role; }
        if ("name" in b && String(b.name || "").trim() !== (t.name || "")) { notes.push(`Changed ${t.username}'s name`); t.name = String(b.name || "").trim(); }
        if ("email" in b && String(b.email || "").trim() !== (t.email || "")) { notes.push(`Changed ${t.username}'s email`); t.email = String(b.email || "").trim(); }
        if ("disabled" in b && !!b.disabled !== !!t.disabled) { notes.push(`${b.disabled ? "Disabled" : "Enabled"} account ${t.username}`); t.disabled = !!b.disabled; }
        if ("password" in b) { notes.push(`Reset ${t.username}'s password`); Object.assign(t, hashPassword(b.password)); if (t.id !== u.id) t.mustChange = true; }
        saveUser(t);
        if (t.disabled || "password" in b) Q.delUserSessions.run(t.id, u._token);
        for (const n of notes) logChange(u, "account", "users", t.id, n);
        kickUser(t.id); broadcast({ type: "users" });
        return send(res, 200, publicUser(t));
      }
      if (req.method === "DELETE") {
        if (t.owner) return err(res, 400, "invalid_argument", "The owner account can't be deleted.");
        if (t.id === u.id) return err(res, 400, "invalid_argument", "You can't delete your own account.");
        tx(() => { Q.delUser.run(id); Q.delUserSessions.run(id, ""); Q.delUserSubs.run(id); });
        logChange(u, "account", "users", id, `Deleted account ${t.username}`);
        kickUser(id); broadcast({ type: "users" });
        return send(res, 200, { ok: true });
      }
    }

    /* --- photos & files attached to intersections --- */
    if (p === "/api/files" && req.method === "POST") {
      if (!(can(u, "inters.edit") || can(u, "devices.add") || can(u, "devices.edit"))) return err(res, 403, "forbidden", "Your role can't upload files.");
      const inter = String(url.searchParams.get("inter") || "").slice(0, 400), label = String(url.searchParams.get("label") || "").slice(0, 400);
      const name = cleanFileName(url.searchParams.get("name"));
      if (!inter) return err(res, 400, "invalid_argument", "Which intersection is this for?");
      const len = parseInt(req.headers["content-length"] || "0", 10);
      if (len > MAX_UPLOAD) return err(res, 413, "too_large", `Files can be up to ${Math.round(MAX_UPLOAD / 1048576)} MB.`);
      // a photo sent again after a lost connection carries the same uid, so it's stored once
      const uid = String(url.searchParams.get("uid") || "");
      if (uid && !/^[a-f0-9]{32}$/.test(uid)) return err(res, 400, "invalid_argument", "Bad upload id.");
      const id = "f_" + (uid ? crypto.createHash("sha256").update(u.id + "|" + uid).digest("hex").slice(0, 24) : crypto.randomBytes(12).toString("hex"));
      const already = () => { const f = uid && getDoc("files", id); return f ? { id, ...f } : null; };
      if (already()) { req.resume(); return send(res, 200, already()); }
      const tmp = path.join(FILES_DIR, id + "." + crypto.randomBytes(4).toString("hex") + ".part");
      const size = await new Promise(resolve => {
        let n = 0, done = false; const out = fs.createWriteStream(tmp);
        const fail = () => { if (done) return; done = true; out.destroy(); fs.rm(tmp, { force: true }, () => {}); resolve(-1); };
        req.on("data", ch => { n += ch.length; if (n > MAX_UPLOAD) { fail(); req.destroy(); } });
        req.on("error", fail); req.on("aborted", fail);
        out.on("error", fail);
        out.on("finish", () => { if (!done) { done = true; resolve(n); } });
        req.pipe(out);
      });
      if (size < 0) return err(res, 413, "too_large", `Files can be up to ${Math.round(MAX_UPLOAD / 1048576)} MB.`);
      if (size === 0) { fs.rmSync(tmp, { force: true }); return err(res, 400, "invalid_argument", "That file is empty."); }
      if (already()) { fs.rmSync(tmp, { force: true }); return send(res, 200, already()); }
      fs.renameSync(tmp, path.join(FILES_DIR, id));
      const type = String(req.headers["content-type"] || "").split(";")[0].trim().toLowerCase().slice(0, 100) || "application/octet-stream";
      const meta = { inter, label, name, type, size, uploaded: new Date().toISOString(), by: u.id, byName: u.name || u.username, ...(LAYOUT_NAME.test(name) ? { tag: LAYOUT_TAG } : {}) };
      putDoc("files", id, meta);
      logChange(u, "create", "files", id, `Uploaded ${/^image\//.test(type) ? "photo" : "file"} “${name}”${label ? ` to ${label}` : ""} (${fmtSize(size)})`);
      broadcast({ type: "change", coll: "files", id, data: meta });
      return send(res, 200, { id, ...meta });
    }
    const fileM = p.match(/^\/api\/files\/(f_[a-f0-9]{24})$/);
    if (fileM) {
      const id = fileM[1], meta = getDoc("files", id), file = path.join(FILES_DIR, id);
      if (req.method === "DELETE") {
        if (!meta) return err(res, 404, "not_found", "That file is already gone.");
        if (!(userRole(u) === "admin" || meta.by === u.id)) return err(res, 403, "forbidden", "Only an admin or the person who uploaded it can delete this file.");
        delDoc("files", id); fs.rm(file, { force: true }, () => {});
        logChange(u, "delete", "files", id, `Deleted ${/^image\//.test(meta.type) ? "photo" : "file"} “${meta.name}”${meta.label ? ` from ${meta.label}` : ""}`, meta, null);
        broadcast({ type: "change", coll: "files", id, data: null });
        return send(res, 200, { ok: true });
      }
      if (req.method !== "GET") return err(res, 405, "invalid_argument", "Method not allowed.");
      if (!meta || !fs.existsSync(file)) return err(res, 404, "not_found", "That file isn't on the server any more.");
      return serveFile(req, res, file, meta, url.searchParams.get("download") === "1");
    }

    /* --- change log (admins): newest first, ?q= search, ?before=<id> for the next page --- */
    if (p === "/api/changelog" && req.method === "GET") {
      if (userRole(u) !== "admin") return err(res, 403, "forbidden", "Only admins can see the logs.");
      const limit = Math.min(200, Math.max(1, parseInt(url.searchParams.get("limit") || "50", 10) || 50));
      const before = parseInt(url.searchParams.get("before") || "0", 10) || 0;
      const q = String(url.searchParams.get("q") || "").trim().slice(0, 100);
      const where = [], args = [];
      if (before > 0) { where.push("id < ?"); args.push(before); }
      const type = url.searchParams.get("type");
      if (type === "logins") where.push("action IN ('login','logout','login_failed')");
      else if (type === "changes") where.push("action NOT IN ('login','logout','login_failed')");
      for (const word of q.split(/\s+/).filter(Boolean).slice(0, 5)) {
        where.push("(summary LIKE ? ESCAPE '\\' OR username LIKE ? ESCAPE '\\')");
        const like = "%" + word.replace(/[\\%_]/g, m => "\\" + m) + "%"; args.push(like, like);
      }
      const rows = db.prepare(`SELECT id, at, user_id, username, action, coll, doc_id, summary, before, after FROM changelog ${where.length ? "WHERE " + where.join(" AND ") : ""} ORDER BY id DESC LIMIT ?`).all(...args, limit + 1);
      const more = rows.length > limit;
      return send(res, 200, { entries: rows.slice(0, limit).map(r => ({ ...r, before: parse(r.before), after: parse(r.after) })), more, keepDays: CHANGELOG_DAYS });
    }

    /* --- backup (admins) --- */
    if (p === "/api/backup" && req.method === "GET") {
      if (userRole(u) !== "admin") return err(res, 403, "forbidden", "Only admins can download backups.");
      const stamp = localDate(new Date());
      res.writeHead(200, { "Content-Type": "application/json", "Content-Disposition": `attachment; filename="traffic-ip-backup-${stamp}.json"`, "Cache-Control": "no-store" });
      return res.end(JSON.stringify({ app: "Traffic-IP", version: VERSION, exported: new Date().toISOString(), collections: exportCollections() }, null, 1));
    }

    /* --- restore (admins): replace all app data in one step; accounts are left alone --- */
    if (p === "/api/restore" && req.method === "POST") {
      if (userRole(u) !== "admin") return err(res, 403, "forbidden", "Only admins can restore a backup.");
      const b = await readBody(req, 100 * 1024 * 1024);
      const c = b && b.collections;
      if (!c || typeof c !== "object" || typeof c.devices !== "object" || typeof c.intersections !== "object") return err(res, 400, "invalid_argument", "That file isn't a Traffic-IP backup.");
      const next = {};
      for (const [name, docs] of Object.entries(c)) {
        if (RESERVED.has(name)) continue;
        if (!SEG.test(name) || name.startsWith("_") || !docs || typeof docs !== "object" || Array.isArray(docs)) continue;
        next[name] = {};
        for (const [id, d] of Object.entries(docs)) if (SEG.test(id) && d && typeof d === "object" && !Array.isArray(d)) next[name][id] = d;
      }
      // keep a copy of what's being replaced, next to the automatic backups
      const isReset = b.reset === true;
      const stamp = new Date().toISOString().replace(/[:.]/g, "-");
      const old = { devices: Q.countColl.get("devices").n, intersections: Q.countColl.get("intersections").n };
      fs.writeFileSync(path.join(BACKUP_DIR, `before-${isReset ? "reset" : "restore"}-${stamp}.json`), JSON.stringify({ app: "Traffic-IP", version: VERSION, exported: new Date().toISOString(), collections: exportCollections() }));
      tx(() => { Q.clearDocs.run(); for (const [name, docs] of Object.entries(next)) for (const [id, d] of Object.entries(docs)) putDoc(name, id, d); });
      if (isReset) {
        // a clean start: the uploaded files move into the backups folder (not deleted outright)
        try { const keep = path.join(BACKUP_DIR, `files-before-reset-${stamp}`); if (fs.readdirSync(FILES_DIR).length) { fs.renameSync(FILES_DIR, keep); fs.mkdirSync(FILES_DIR, { recursive: true }); } } catch (e) { console.error("moving files on reset:", e.message); }
        logChange(u, "restore", null, null, `Reset the database — clean start (deleted ${old.devices} device${old.devices === 1 ? "" : "s"} and ${old.intersections} intersection${old.intersections === 1 ? "" : "s"}; a copy was saved on the server)`);
        console.log(`Database reset by ${u.username} (${old.devices} devices, ${old.intersections} intersections removed; copy in backups/before-reset-${stamp}.json).`);
      } else {
        logChange(u, "restore", null, null, `Restored a backup from ${b.exported && !isNaN(new Date(b.exported)) ? localDate(new Date(b.exported)) : "an unknown date"} (${Object.keys(next.devices || {}).length} devices, ${Object.keys(next.intersections || {}).length} intersections)`);
        console.log(`Backup restored by ${u.username}: ${Object.keys(next.devices || {}).length} devices, ${Object.keys(next.intersections || {}).length} intersections.`);
      }
      setTimeout(() => broadcast({ type: "reload" }), 300);   // every open page reloads with the restored data
      schedulePings(1000);
      return send(res, 200, { ok: true });
    }

    /* --- locks (cooperative leases for IP assignment) --- */
    const lockM = p.match(/^\/api\/lock\/([^/]+)\/([^/]+)$/);
    if (lockM && req.method === "POST") {
      const [, c, id] = lockM;
      if (!SEG.test(c) || !SEG.test(id)) return err(res, 400, "invalid_argument", "Bad path.");
      if (!writeAllowed(u, "locks", id, "update")) return err(res, 403, "forbidden", "Not allowed.");
      const b = await readBody(req);
      const key = c + "/" + id, now = Date.now();
      const ttl = Math.min(600000, Math.max(1000, +b.ttlMs || 30000));
      const cur = leases.get(key);
      if (cur && cur.expires > now && cur.holder !== b.holder) return send(res, 200, { acquired: false, expiresAt: new Date(cur.expires).toISOString() });
      leases.set(key, { holder: String(b.holder || ""), expires: now + ttl });
      return send(res, 200, { acquired: true, holder: b.holder, expiresAt: new Date(now + ttl).toISOString() });
    }

    /* --- documents --- */
    const m = p.match(/^\/api\/data\/([^/]+)(?:\/([^/]+))?$/);
    if (m) {
      const [, c, id] = m;
      if (!SEG.test(c) || (id && !SEG.test(id)) || c.startsWith("_")) return err(res, 400, "invalid_argument", "Bad path.");
      if (req.method === "GET") {
        if (!id) {
          // stream rows straight from the database (no re-parsing), so large inventories load quickly
          const rows = Q.listDocs.all(c);
          res.writeHead(200, { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" });
          return res.end("[" + rows.map(r => `{"id":${JSON.stringify(r.id)},"data":${r.data}}`).join(",") + "]");
        }
        const d = getDoc(c, id);
        return send(res, 200, d ? { id, exists: true, data: d } : { id, exists: false });
      }
      if (!id) return err(res, 400, "invalid_argument", "Missing id.");
      if (req.method === "PUT") {
        const before = getDoc(c, id), exists = before !== undefined;
        if (!writeAllowed(u, c, id, exists ? "update" : "create")) return err(res, 403, "forbidden", "Your role doesn't allow that change.");
        const raw = await readBody(req);
        const data = c === "files" ? { ...before, inter: String(raw.inter || before.inter).slice(0, 400), label: String(raw.label || before.label || "").slice(0, 400) } : raw;
        if (c === "files" && "tag" in raw) { if (raw.tag === LAYOUT_TAG) data.tag = LAYOUT_TAG; else delete data.tag; }
        const v = validate(c, id, data, before);
        if (v) return v.conflict ? err(res, 409, "conflict", v.conflict) : err(res, 400, "invalid_argument", v);
        putDoc(c, id, data);
        if (!exists || diffFields(before, data).length) logChange(u, exists ? "update" : "create", c, id, describeChange(c, before, data, id), before, data);
        broadcast({ type: "change", coll: c, id, data });
        if (c === "admin" && id === "settings") schedulePings(0);
        return send(res, 200, { ok: true });
      }
      if (req.method === "DELETE") {
        if (!writeAllowed(u, c, id, "delete")) return err(res, 403, "forbidden", "Your role doesn't allow that change.");
        const before = getDoc(c, id);
        delDoc(c, id);
        if (before !== undefined) logChange(u, "delete", c, id, describeChange(c, before, null, id), before, null);
        broadcast({ type: "change", coll: c, id, data: null });
        return send(res, 200, { ok: true });
      }
    }
    return err(res, 404, "not_found", "Not found.");
  } catch (e) {
    console.error(e);
    if (!res.headersSent) err(res, e.message === "too large" ? 413 : 400, "invalid_argument", e.message === "too large" ? "Request too large." : "Bad request.");
  }
});

schedulePings(3000);
server.listen(PORT, () => {
  console.log(`Traffic-IP v${VERSION} running on port ${PORT} (data in ${DATA_DIR})`);
  if (!userCount()) console.log("No accounts yet — open the app in a browser to create the owner account.");
});
