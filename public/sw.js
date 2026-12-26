// Traffic-IP: lets the installed app open without a connection.
// Keeps only the app itself (page, scripts, icons). It never touches /api/, so no inventory data is stored here;
// that lives encrypted in offline.js. Registered as /sw.js on devices where offline access is turned on.
// Registered as /sw.js?push when only notifications are on: then it shows notifications and keeps nothing.
"use strict";
const PUSH_ONLY = new URL(self.location.href).searchParams.has("push");
const CACHE = "traffic-ip-shell";
const SHELL = ["/", "/standalone.js", "/offline.js", "/manifest.webmanifest", "/favicon.png", "/apple-touch-icon.png", "/icon-192.png", "/icon-512.png"];
const fromCachePages = new Set();   // pages opened from the saved copy: their scripts come from the same copy, so versions never mix

// all or nothing: a half-finished refresh must not replace a complete saved copy
async function refresh() {
  const got = await Promise.all(SHELL.map(async p => {
    const r = await fetch(p, { cache: "no-cache", credentials: "same-origin" });
    if (!r.ok || r.redirected) throw new Error(p + " " + r.status);
    return [p, r];
  }));
  const c = await caches.open(CACHE);
  await Promise.all(got.map(([p, r]) => c.put(p, r)));
}
function timed(req, ms) {
  return new Promise((resolve, reject) => { const t = setTimeout(() => reject(new Error("timeout")), ms); fetch(req).then(resolve, reject).finally(() => clearTimeout(t)); });
}
const saved = async p => (await caches.open(CACHE)).match(p);

self.addEventListener("install", e => e.waitUntil(PUSH_ONLY ? self.skipWaiting() : refresh().then(() => self.skipWaiting())));
self.addEventListener("activate", e => e.waitUntil((PUSH_ONLY ? caches.delete(CACHE) : Promise.resolve()).then(() => self.clients.claim())));
self.addEventListener("fetch", e => {
  if (PUSH_ONLY) return;
  const url = new URL(e.request.url);
  if (e.request.method !== "GET" || url.origin !== location.origin || url.pathname.startsWith("/api/")) return;
  const page = e.request.mode === "navigate" && url.pathname === "/";
  if (!page && !SHELL.includes(url.pathname)) return;
  e.respondWith((async () => {
    if (!page && fromCachePages.has(e.clientId)) { const c = await saved(url.pathname); if (c) return c; }
    try {
      const r = await timed(e.request, 4000);
      if (r.status >= 500) throw new Error("server down");     // the proxy answers, but the app behind it doesn't
      if (page && r.ok) e.waitUntil(refresh().catch(() => {}));
      return r;
    } catch (ex) {
      const c = await saved(url.pathname);
      if (!c) throw ex;
      if (page && e.resultingClientId) fromCachePages.add(e.resultingClientId);
      return c;
    }
  })());
});

/* ---------- notifications ---------- */
self.addEventListener("push", e => {
  let m = {};
  try { m = e.data ? e.data.json() : {}; } catch { m = { body: e.data ? e.data.text() : "" }; }
  e.waitUntil(self.registration.showNotification(m.title || "Traffic-IP", {
    body: m.body || "", tag: m.tag || undefined, icon: "/icon-192.png", badge: "/icon-192.png", data: { url: m.url || "/" },
  }));
});
self.addEventListener("notificationclick", e => {
  e.notification.close();
  const url = new URL((e.notification.data && e.notification.data.url) || "/", self.location.origin).href;
  e.waitUntil((async () => {
    const open = await self.clients.matchAll({ type: "window", includeUncontrolled: true });
    const same = open.find(c => new URL(c.url).origin === self.location.origin);
    if (same) { await same.focus(); if (same.url !== url && "navigate" in same) await same.navigate(url).catch(() => {}); return; }
    await self.clients.openWindow(url);
  })());
});
