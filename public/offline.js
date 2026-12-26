// Offline access for the installed app (optional, turned on per device under Account).
// A passkey on the device (Face ID) produces the encryption key through the WebAuthn PRF
// extension. The key is never stored, so what's kept on the device can't be read without unlocking it.
// Kept: the inventory, documents labeled "detector-layout", and photos waiting to be uploaded. Other photos are never kept.
(function () {
  "use strict";
  const DB = "traffic-ip-offline", LAYOUT = "detector-layout", RELOCK_MS = 15 * 60000;
  const te = new TextEncoder(), td = new TextDecoder();
  const b64 = buf => btoa(String.fromCharCode(...new Uint8Array(buf)));
  const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
  const rand = n => crypto.getRandomValues(new Uint8Array(n));
  const hex = n => Array.from(rand(n), b => b.toString(16).padStart(2, "0")).join("");
  const fire = () => window.dispatchEvent(new Event("iid-offline"));

  /* ---------- device storage ---------- */
  let dbp = null;
  const open = () => dbp ||= new Promise((resolve, reject) => {
    const r = indexedDB.open(DB, 1);
    r.onupgradeneeded = () => ["cfg", "snap", "docs", "queue"].forEach(s => r.result.createObjectStore(s));
    r.onsuccess = () => resolve(r.result);
    r.onerror = () => { dbp = null; reject(r.error); };
  });
  async function store(name, mode, fn) {
    const d = await open();
    return new Promise((resolve, reject) => {
      const tx = d.transaction(name, mode), q = fn(tx.objectStore(name));
      tx.oncomplete = () => resolve(q && q.result);
      tx.onerror = tx.onabort = () => reject(tx.error || new Error("Storage failed."));
    });
  }
  const get = (s, k) => store(s, "readonly", o => o.get(k));
  const put = (s, k, v) => store(s, "readwrite", o => o.put(v, k));
  const del = (s, k) => store(s, "readwrite", o => o.delete(k));
  const keys = s => store(s, "readonly", o => o.getAllKeys());
  const clear = s => store(s, "readwrite", o => o.clear());

  /* ---------- encryption ---------- */
  let cfg = null, key = null;            // cfg: which passkey to ask for (not secret); key: only in memory, after unlocking
  async function enc(name, bytes) {
    const iv = rand(12);
    return { iv, ct: await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: te.encode(name) }, key, bytes) };
  }
  const dec = (name, r) => crypto.subtle.decrypt({ name: "AES-GCM", iv: r.iv, additionalData: te.encode(name) }, key, r.ct);
  const encJson = (name, v) => enc(name, te.encode(JSON.stringify(v)));
  const decJson = async (name, r) => JSON.parse(td.decode(await dec(name, r)));
  async function toKey(prf) {
    const base = await crypto.subtle.importKey("raw", prf, "HKDF", false, ["deriveKey"]);
    return crypto.subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt: new Uint8Array(32), info: te.encode("traffic-ip offline v1") }, base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  }

  /* ---------- passkey ---------- */
  const NO_PRF = "This device or browser can't protect an offline copy with Face ID, so nothing was saved. It needs a recent version of iOS.";
  async function askKey(c, signal) {
    const cred = await navigator.credentials.get({ signal, publicKey: {
      challenge: rand(32), rpId: location.hostname, userVerification: "required", timeout: 60000,
      allowCredentials: [{ type: "public-key", id: unb64(c.cred), transports: ["internal"] }],
      extensions: { prf: { eval: { first: unb64(c.salt) } } },
    } });
    const out = cred.getClientExtensionResults().prf?.results?.first;
    if (!out) throw new Error(NO_PRF);
    return toKey(out);
  }
  // Chrome on iPhone/iPad keeps passkeys in the Google account and needs a connection to use them (Android keeps them on the phone)
  const IOS = /iPhone|iPad|iPod/.test(navigator.userAgent) || (/Macintosh/.test(navigator.userAgent) && navigator.maxTouchPoints > 1);
  const GOOGLE = "ea9b8d664d011d213ce4b6b48cb575d4";
  function madeBy(cred) {
    try { return Array.from(new Uint8Array(cred.response.getAuthenticatorData()).slice(37, 53), b => b.toString(16).padStart(2, "0")).join(""); } catch { return ""; }
  }
  async function canEnroll() {
    if (!window.isSecureContext) return "Offline access needs the secure (https) address of this app.";
    if (!window.PublicKeyCredential || !window.indexedDB || !navigator.serviceWorker) return NO_PRF;
    if (!(await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable().catch(() => false))) return "Set up Face ID on this device first.";
    const caps = await PublicKeyCredential.getClientCapabilities?.().catch(() => null);
    return caps && caps["extension:prf"] === false ? NO_PRF : "";
  }
  async function enroll(user) {
    const salt = rand(32), label = `${user.username} (offline access)`;
    const cred = await navigator.credentials.create({ publicKey: {
      // a new id each time: devices that share passkeys must not replace each other's
      rp: { id: location.hostname, name: "Traffic-IP" }, user: { id: rand(16), name: label, displayName: label },
      challenge: rand(32), pubKeyCredParams: [{ type: "public-key", alg: -7 }, { type: "public-key", alg: -257 }], timeout: 60000,
      authenticatorSelection: { authenticatorAttachment: "platform", residentKey: "preferred", userVerification: "required" },
      extensions: { prf: { eval: { first: salt } } },
    } });
    if (IOS && madeBy(cred) === GOOGLE) {
      PublicKeyCredential.signalUnknownCredential?.({ rpId: location.hostname, credentialId: b64(cred.rawId).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "") })?.catch?.(() => {});
      throw new Error("That passkey was saved in Chrome, which can't unlock the app without a connection. Tap Turn on again and choose Passwords instead of Chrome.");
    }
    const ext = cred.getClientExtensionResults().prf, next = { cred: b64(cred.rawId), salt: b64(salt), userId: user.id };
    if (ext?.enabled === false) throw new Error(NO_PRF);
    const k = ext?.results?.first ? await toKey(ext.results.first) : await askKey(next);   // some devices only answer on a second prompt
    await Promise.all(["snap", "docs", "queue"].map(clear));
    await put("cfg", "cfg", next);
    cfg = next; key = k; mine = true; docIds.clear(); items = [];
    navigator.storage?.persist?.().catch(() => {});
    await registerSW();
    touch(); await saveNow(); syncDocs(); fire();
  }
  const registerSW = () => navigator.serviceWorker?.register("/sw.js").catch(e => console.warn("offline shell:", e));

  /* ---------- lock screen ---------- */
  function lock({ password }) {
    return new Promise(resolve => {
      const host = document.createElement("div");
      host.id = "lockScreen";
      host.innerHTML = `<style>
        #lockScreen{position:fixed;inset:0;z-index:60;background:var(--bg,#f4f5f2);color:var(--ink,#111);display:flex;align-items:center;justify-content:center;padding:20px;font-family:var(--sans,system-ui)}
        #lockScreen>div{width:100%;max-width:320px;text-align:center}
        #lockScreen img{width:88px;height:88px;object-fit:contain;border-radius:18px} #lockScreen h1{font-size:20px;margin:14px 0 4px} #lockScreen p{margin:0 0 18px;color:var(--muted,#666);font-size:14px}
        #lockScreen button{width:100%;font:inherit;font-weight:600;padding:13px;border-radius:8px;border:none;background:var(--accent,#e0a100);color:#1c2321;cursor:pointer}
        #lockScreen button.link{background:none;color:var(--muted,#666);font-weight:400;margin-top:8px}
        #lockScreen .err{color:var(--danger,#b3261e);font-size:13px;min-height:18px;margin-top:10px}
      </style><div><img src="/icon-192.png" alt=""><h1>Traffic-IP is locked</h1><p>Use Face ID to open it.</p>
        <button type="button" class="go">Unlock with Face ID</button>${password ? `<button type="button" class="link">Sign in with password instead</button>` : ""}<div class="err" role="alert"></div></div>`;
      const go = host.querySelector(".go"), err = host.querySelector(".err");
      const finish = how => { host.remove(); resolve(how); };
      let ctl = null;
      const tryUnlock = async quiet => {
        ctl?.abort(); const my = ctl = new AbortController();     // tapping the button replaces a prompt that never showed
        err.textContent = "";
        try { key = await askKey(cfg, my.signal); await loadIndex(); finish("unlocked"); }
        catch (ex) { if (!quiet && my === ctl) err.textContent = ex?.name === "NotAllowedError" ? "Not unlocked. Try again." + (IOS && !navigator.onLine ? " If the passkey was saved in Chrome, it only works with a connection: once you're online, turn offline access off and on again under Account, and choose Passwords." : "") : ex?.message || "Couldn't unlock."; }
      };
      go.onclick = () => tryUnlock(false);
      const link = host.querySelector(".link");
      if (link) link.onclick = async () => {
        link.disabled = true; err.textContent = "";
        ctl?.abort();
        try { await password(); finish("password"); }
        catch { err.textContent = "Signing in with a password needs a connection."; }
        finally { link.disabled = false; }
      };
      const mount = () => { document.body.appendChild(host); go.focus(); tryUnlock(true); };   // some browsers prompt right away; others wait for the button
      document.body ? mount() : document.addEventListener("DOMContentLoaded", mount);
    });
  }
  let hiddenAt = 0;
  document.addEventListener("visibilitychange", () => {
    if (document.hidden) { hiddenAt = Date.now(); if (dirty.size) saveNow(); return; }
    if (key && hiddenAt && Date.now() - hiddenAt > RELOCK_MS && !document.getElementById("lockScreen")) lock({});
    hiddenAt = 0;
  });

  /* ---------- saved copy of the inventory ---------- */
  let src = null, mine = false, online = false, savedAt = null, timer = 0, saving = Promise.resolve();
  const dirty = new Set();
  const touch = () => { if (src) Object.keys(src.cache).forEach(c => dirty.add(c)); };
  const active = () => !!(cfg && key && mine);
  function changed(c) { if (!active() || !online) return; dirty.add(c); clearTimeout(timer); timer = setTimeout(saveNow, 1500); if (c === "files") syncDocs(); }
  function saveNow() {
    return saving = saving.then(async () => {
      if (!active() || !online) return;
      const list = [...dirty]; dirty.clear();
      try {
        for (const c of list) if (src.cache[c]) await put("snap", "c:" + c, await encJson("c:" + c, [...src.cache[c]]));
        const at = new Date().toISOString();
        await put("snap", "head", await encJson("head", { session: src.session(), at })); savedAt = at;
      } catch (e) { list.forEach(c => dirty.add(c)); console.warn("offline copy not saved:", e); }
    });
  }
  setInterval(() => { if (active() && online && !document.hidden) saveNow(); }, 60000);   // keeps "last updated" honest
  async function loadSnapshot() {
    const h = await get("snap", "head"); if (!h) return null;
    const head = await decJson("head", h), colls = {};
    for (const k of await keys("snap")) if (k.startsWith("c:")) colls[k.slice(2)] = new Map(await decJson(k, await get("snap", k)));
    savedAt = head.at; mine = head.session?.id === cfg.userId;
    return mine ? { session: head.session, colls } : null;
  }

  /* ---------- detector-layout documents ---------- */
  const docIds = new Set(), urls = new Map();
  let docRun = null, docAgain = false;
  function syncDocs() {
    if (!active() || !online || !src.cache.files) return;
    if (docRun) { docAgain = true; return; }
    docRun = (async () => {
      const want = new Map([...src.cache.files].filter(([, f]) => f.tag === LAYOUT));
      for (const id of [...docIds]) if (!want.has(id)) { await del("docs", id); docIds.delete(id); dropUrl(id); }
      for (const id of want.keys()) {
        if (docIds.has(id) || !active() || !online) continue;
        try {
          const r = await fetch(`/api/files/${id}`, { credentials: "same-origin" });
          if (!r.ok) continue;
          await put("docs", id, await enc("d:" + id, await r.arrayBuffer())); docIds.add(id);
        } catch (e) { console.warn("layout not saved:", id, e); }
      }
    })().catch(e => console.warn("layouts:", e)).finally(() => { docRun = null; fire(); if (docAgain) { docAgain = false; syncDocs(); } });
  }
  const dropUrl = k => { if (urls.has(k)) { URL.revokeObjectURL(urls.get(k)); urls.delete(k); } };
  async function blobUrl(k, make) { if (!urls.has(k)) { const b = await make(); if (!urls.has(k)) urls.set(k, URL.createObjectURL(b)); } return urls.get(k); }
  const docUrl = (id, type) => blobUrl(id, async () => new Blob([await dec("d:" + id, await get("docs", id))], { type: type || "application/octet-stream" }));

  /* ---------- photos waiting to be uploaded ---------- */
  let items = [], flushing = false;      // items: [{uid, inter, label, name, type, size, at, draft?, error?, moved?}]; draft: taken, but not saved to the intersection yet
  async function loadIndex() {
    docIds.clear(); (await keys("docs")).forEach(k => docIds.add(k));
    items = [];
    for (const uid of await keys("queue")) items.push(await decJson("q:" + uid, (await get("queue", uid)).meta));
    items.sort((a, b) => a.at.localeCompare(b.at));
  }
  async function saveMeta(it) { const r = await get("queue", it.uid); if (r) await put("queue", it.uid, { ...r, meta: await encJson("q:" + it.uid, it) }); }
  async function addPhoto(file, inter, label, uid, draft) {
    if (!active()) throw new Error("Offline access isn't on.");
    const it = { uid, inter, label, name: file.name || "photo.jpg", type: file.type || "image/jpeg", size: file.size, at: new Date().toISOString(), ...(draft ? { draft: true } : {}) };
    try { await put("queue", uid, { meta: await encJson("q:" + uid, it), data: await enc("p:" + uid, await file.arrayBuffer()) }); }
    catch (e) { throw new Error(e?.name === "QuotaExceededError" ? "This device is out of storage space." : "The photo couldn't be saved on this device."); }
    items.push(it); fire();
  }
  const photoBytes = async uid => dec("p:" + uid, (await get("queue", uid)).data);
  const photoUrl = it => blobUrl(it.uid, async () => new Blob([await photoBytes(it.uid)], { type: it.type }));
  async function discard(uid) { await del("queue", uid); items = items.filter(x => x.uid !== uid); dropUrl(uid); fire(); }
  async function commit(uids) { for (const it of items) if (it.draft && uids.includes(it.uid)) { delete it.draft; await saveMeta(it); } fire(); }
  async function move(uid, inter, label) { const it = items.find(x => x.uid === uid); if (!it) return; Object.assign(it, { inter, label }); delete it.moved; delete it.error; await saveMeta(it); fire(); }
  // hasInter: is the intersection still there? (it may have been renamed or removed meanwhile)
  async function flush(hasInter) {
    if (flushing || !active() || !online || !items.some(x => !x.draft)) return 0;
    flushing = true; let sent = 0; fire();
    try {
      for (const it of [...items]) {
        if (!active() || !online) break;
        if (it.draft) continue;
        if (!hasInter(it.inter)) { if (!it.moved) { it.moved = true; await saveMeta(it); } continue; }
        delete it.moved;
        const ctl = new AbortController(), t = setTimeout(() => ctl.abort(), 300000);
        let r, j = null;
        try {
          r = await fetch(`/api/files?${new URLSearchParams({ inter: it.inter, label: it.label, name: it.name, uid: it.uid })}`, {
            method: "POST", credentials: "same-origin", signal: ctl.signal, body: await photoBytes(it.uid),
            headers: { "X-Requested-With": "iid", "Content-Type": it.type } });
          j = await r.json().catch(() => null);
        } catch { break; } finally { clearTimeout(t); }          // connection lost again: keep it and try later
        if (r.ok && j?.id) { await discard(it.uid); sent++; continue; }
        if (r.status === 401 || r.status === 429 || r.status >= 500 || !j?.error) break;
        it.error = j.error.message; await saveMeta(it);           // the server said no: keep the photo and say why
      }
    } finally { flushing = false; fire(); }
    return sent;
  }

  /* ---------- turning off, signing out ---------- */
  async function forget() { await clear("snap"); await clear("docs"); docIds.clear(); [...urls.keys()].forEach(dropUrl); savedAt = null; }
  async function turnOff() {
    key = null; clearTimeout(timer); await saving;
    await forget(); await clear("queue"); await clear("cfg"); cfg = null; mine = false; items = [];
    const reg = await navigator.serviceWorker?.getRegistration().catch(() => null);
    // a device signed up for notifications keeps its worker (notifications only); otherwise it goes
    const sub = reg && await reg.pushManager?.getSubscription().catch(() => null);
    if (sub) await navigator.serviceWorker.register("/sw.js?push").catch(() => {}); else if (reg) await reg.unregister();
    if (window.caches) await caches.delete("traffic-ip-shell");
    fire();
  }

  window.__offline = {
    LAYOUT, canEnroll, enroll, lock, loadSnapshot, changed, forget, turnOff, flush, addPhoto, commit, IOS, photoUrl, discard, move, docUrl,
    async init(source) { src = source; try { cfg = (await get("cfg", "cfg")) || null; } catch { cfg = null; } if (cfg) registerSW(); return cfg; },
    // the signed-in account, once the server has confirmed it
    async attach(user) {
      if (!cfg) return;
      mine = cfg.userId === user.id;
      if (!mine && !(await keys("queue")).length) await turnOff();   // someone else uses this device now, and nothing is waiting
    },
    setOnline(v) { online = v; if (v && active()) { touch(); clearTimeout(timer); timer = setTimeout(saveNow, 1500); syncDocs(); } fire(); },
    newUid: () => hex(16),
    active, viewOnly: () => !!cfg && !online && active(),
    get cfg() { return cfg; }, get mine() { return mine; }, get unlocked() { return !!key; }, get savedAt() { return savedAt; },
    get queue() { return items; }, get flushing() { return flushing; }, hasDoc: id => docIds.has(id), get docCount() { return docIds.size; },
  };
})();
