"use strict";

const CACHE_VERSION = "__ASSET_STAMP__";
const CACHE_PREFIX = "Casanon-cache-";
const CACHE_NAME = `${CACHE_PREFIX}${CACHE_VERSION}`;
const STRINGS_CACHE = "Casanon-offline-strings";
const NAV_TIMEOUT_MS = 8000;
const REQUEST_TIMEOUT_MS = 30000;
const STATIC_MAX_BYTES = 50 * 1024 * 1024;
const STATIC_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const VARIANT_KEY = "/__offline/current-variant";
let staticCacheWrite = Promise.resolve();
const PRECACHE_ASSETS = [
  `/static/css/common.css?v=${CACHE_VERSION}`,
  `/static/css/components.css?v=${CACHE_VERSION}`,
  `/static/css/public.css?v=${CACHE_VERSION}`,
  `/static/js/app.js?v=${CACHE_VERSION}`,
  `/static/icons/icon-192.png?v=${CACHE_VERSION}`,
  `/static/icons/icon-512.png?v=${CACHE_VERSION}`,
];
const DEFAULT_STRINGS = {
  lang: "en",
  dir: "ltr",
  title: "Offline",
  heading: "You are offline",
  message: "This page could not be loaded and no cached copy is available. Check your connection and try again.",
  unavailable_title: "Unavailable",
  unavailable_heading: "This page could not be loaded",
  unavailable_message: "The site did not respond. It may be restarting; this page tries again automatically.",
  reload: "Reload",
};

self.addEventListener("install", (event) => {
  event.waitUntil(caches.open(CACHE_NAME).then(async (cache) => {
    for (const asset of PRECACHE_ASSETS) {
      const request = new Request(new URL(asset, self.location.origin));
      const response = await fetchWithTimeout(request, REQUEST_TIMEOUT_MS, "required app asset unavailable");
      if (!response.ok || response.redirected) throw new Error("required app asset unavailable");
      await writeStaticAsset(cache, request, response);
    }
  }));
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((key) => key.toLowerCase().startsWith("casanon-") && key !== CACHE_NAME && key !== STRINGS_CACHE).map((key) => caches.delete(key))))
      .then(() => self.clients.claim()),
  );
});

self.addEventListener("message", (event) => {
  const data = event.data || {};
  if (data.type === "SKIP_WAITING") {
    self.skipWaiting();
    return;
  }
  if (data.type === "OFFLINE_VARIANT" && validVariant(data.variant || "")) {
    event.waitUntil(caches.open(CACHE_NAME).then((cache) => cache.put(VARIANT_KEY, new Response(data.variant))));
  }
});

self.addEventListener("fetch", (event) => {
  const { request } = event;
  const url = new URL(request.url);
  if (request.method !== "GET" || url.origin !== self.location.origin) return;
  if (url.pathname.startsWith("/api/")) return;

  if (request.mode === "navigate") {
    event.respondWith(handleNavigation(request, url));
    return;
  }

  if (url.pathname.startsWith("/static/")) {
    if (url.pathname.startsWith("/static/css/") && ["runtime.css", "swagger-theme.css", "graphql-theme.css"].includes(url.pathname.split("/").pop())) {
      event.respondWith(handleGeneratedStylesheet(request));
      return;
    }
    event.respondWith(handleStaticAsset(request));
    return;
  }

  event.respondWith(handleNetworkFirst(request));
});

function validVariant(value) {
  return /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(value);
}

function offlineKey(variant, url) {
  return new Request(`${url.origin}/__offline/${variant}${url.pathname}${url.search}`);
}

function fetchWithTimeout(request, milliseconds, timeoutMessage) {
  const controller = new AbortController();
  let timedOut = false;
  const timer = setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, milliseconds);
  return fetch(request, { signal: controller.signal })
    .catch((error) => {
      if (timedOut) throw new Error(timeoutMessage);
      throw error;
    })
    .finally(() => clearTimeout(timer));
}

async function fetchNavigation(request) {
  const deadline = Date.now() + NAV_TIMEOUT_MS;
  try {
    return await fetchWithTimeout(request, NAV_TIMEOUT_MS, "navigation timeout");
  } catch (error) {
    if (error?.message === "navigation timeout") throw error;
    const remaining = deadline - Date.now();
    if (remaining <= 0) throw error;
    return fetchWithTimeout(request, remaining, "navigation timeout");
  }
}

async function currentVariant(cache) {
  const stored = await cache.match(VARIANT_KEY);
  return stored ? stored.text() : "";
}

async function removeOfflineCopies(cache, url) {
  const target = url.pathname + url.search;
  for (const request of await cache.keys()) {
    const storedURL = new URL(request.url);
    if (!storedURL.pathname.startsWith("/__offline/")) continue;
    const key = storedURL.pathname.slice("/__offline/".length);
    const slash = key.indexOf("/");
    if (slash > 0 && key.slice(slash) + storedURL.search === target) await cache.delete(request);
  }
}

async function handleNavigation(request, url) {
  try {
    const response = await fetchNavigation(request);
    const variant = response.headers.get("X-Offline-Variant") || "";
    await caches.open(CACHE_NAME).then(async (cache) => {
      if (response.ok && !response.redirected && !response.headers.has("Clear-Site-Data") && response.headers.get("X-Offline-Cache") === "public" && validVariant(variant)) {
        await cache.put(offlineKey(variant, url), response.clone());
      } else {
        await removeOfflineCopies(cache, url);
      }
    }).catch(() => {});
    return response;
  } catch {
    try {
      const cache = await caches.open(CACHE_NAME);
      const variant = await currentVariant(cache);
      const copy = variant && validVariant(variant) ? await cache.match(offlineKey(variant, url)) : undefined;
      if (copy) return copy;
    } catch {
      // Cache Storage failure falls through to a synthesized response.
    }
    return offlineFallbackResponse(url);
  }
}

async function handleStaticAsset(request) {
  try {
    const cache = await caches.open(CACHE_NAME);
    const cached = await cache.match(request);
    if (cached) {
      const cachedAt = Number(cached.headers.get("X-Casanon-Cached-At"));
      if (Number.isFinite(cachedAt) && Date.now() - cachedAt < STATIC_TTL_MS) return cached;
      await cache.delete(request);
    }
    const response = await fetchWithTimeout(request, REQUEST_TIMEOUT_MS, "static request timeout");
    if (response.ok && !response.redirected) {
      writeStaticAsset(cache, request, response.clone()).catch(() => {});
    }
    return response;
  } catch {
    return new Response("", { status: 504, statusText: "Gateway Timeout" });
  }
}

async function handleGeneratedStylesheet(request) {
  const cache = await caches.open(CACHE_NAME);
  try {
    const response = await fetchWithTimeout(request, REQUEST_TIMEOUT_MS, "stylesheet request timeout");
    if (response.ok && !response.redirected) await cache.put(request, response.clone());
    return response;
  } catch {
    const cached = await cache.match(request);
    return cached || new Response("", { status: 504, statusText: "Gateway Timeout" });
  }
}

async function cacheStaticAsset(cache, request, response) {
  const body = await response.blob();
  if (body.size > STATIC_MAX_BYTES) return;
  if (body.size > 5 * 1024 * 1024 && self.navigator.storage?.estimate) {
    const estimate = await self.navigator.storage.estimate();
    if (estimate.quota && estimate.usage + body.size > estimate.quota * 0.9) return;
  }
  const entries = [];
  let totalBytes = 0;
  for (const key of await cache.keys()) {
    const entry = await cache.match(key);
    if (!entry || !key.url.includes("/static/")) continue;
    const size = Number(entry.headers.get("Content-Length")) || (await entry.clone().blob()).size;
    totalBytes += size;
    entries.push({ key, time: Number(entry.headers.get("X-Casanon-Cached-At")) || 0, size });
  }
  entries.sort((left, right) => left.time - right.time);
  while (totalBytes + body.size > STATIC_MAX_BYTES && entries.length) {
    const oldest = entries.shift();
    await cache.delete(oldest.key);
    totalBytes -= oldest.size;
  }
  const headers = new Headers(response.headers);
  headers.set("X-Casanon-Cached-At", String(Date.now()));
  if (!headers.has("Content-Length")) headers.set("Content-Length", String(body.size));
  await cache.put(request, new Response(body, { status: response.status, statusText: response.statusText, headers }));
}

function writeStaticAsset(cache, request, response) {
  const write = staticCacheWrite.then(() => cacheStaticAsset(cache, request, response));
  staticCacheWrite = write.catch(() => {});
  return write;
}

async function handleNetworkFirst(request) {
  try {
    return await fetchWithTimeout(request, REQUEST_TIMEOUT_MS, "request timeout");
  } catch {
    try {
      const cached = await (await caches.open(CACHE_NAME)).match(request);
      if (cached) return cached;
    } catch {
      // Cache Storage failure falls through to a real response.
    }
    return new Response("", { status: 504, statusText: "Gateway Timeout" });
  }
}

function escapeHTML(value) {
  return String(value).replace(/[&<>\"]/g, (character) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", "\"": "&quot;" })[character]);
}

async function offlineFallbackResponse(url) {
  let strings = DEFAULT_STRINGS;
  try {
    const response = await (await caches.open(STRINGS_CACHE)).match("/offline-strings.json");
    if (response) strings = Object.assign({}, DEFAULT_STRINGS, await response.json());
  } catch {
    strings = DEFAULT_STRINGS;
  }
  const offline = self.navigator.onLine === false;
  const title = offline ? strings.title : strings.unavailable_title;
  const heading = offline ? strings.heading : strings.unavailable_heading;
  const message = offline ? strings.message : strings.unavailable_message;
  const target = url ? url.pathname + url.search : "/";
  const body = `<!doctype html><html lang="${escapeHTML(strings.lang)}" dir="${escapeHTML(strings.dir)}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="dark light"><meta http-equiv="refresh" content="10"><title>${escapeHTML(title)}</title></head><body><main><h1>${escapeHTML(heading)}</h1><p>${escapeHTML(message)}</p><p><a href="${escapeHTML(target)}">${escapeHTML(strings.reload)}</a></p></main></body></html>`;
  return new Response(body, { status: 503, statusText: "Service Unavailable", headers: { "Content-Type": "text/html; charset=utf-8" } });
}
