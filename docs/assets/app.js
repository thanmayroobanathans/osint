/* FAHNDER: client-side OSINT runner.
 *
 * Every live check calls a public API that sends CORS headers, so the browser
 * can read the answer. Platforms that block cross-origin reads (Instagram, X,
 * LinkedIn...) are never fetched; they become PIVOT rows with links and dorks.
 *
 * Status vocabulary for every row:
 *   FOUND · NOT_FOUND · RATE_LIMITED · TIMEOUT · ERROR   (live checks)
 *   INFO                                                 (DNS / infra data)
 *   PIVOT                                                (not checked, links only)
 * Rate limits, timeouts and blocked requests are never reported as NOT_FOUND.
 */

const VERSION = "1.0.0";
const TIMEOUT_MS = 8000;
const SLOW_TIMEOUT_MS = 20000; // crt.sh is often slow for large domains

// ======================================================================
// small utilities
// ======================================================================
const $ = (s, el = document) => el.querySelector(s);
const $$ = (s, el = document) => [...el.querySelectorAll(s)];
const enc = encodeURIComponent;

// optional GitHub token: raises 60 → 5,000 calls/hour. Never sent anywhere but api.github.com.
const TOKEN_KEY = "fahnder.githubToken";
function ghHeaders() {
  const t = (typeof document !== "undefined" && document.getElementById("gh-token")?.value.trim()) || "";
  return /^(gh[pousr]_|github_pat_)[A-Za-z0-9_]{20,}$/.test(t) ? { Authorization: `Bearer ${t}` } : undefined;
}

function safeUrl(u) {
  try {
    const x = new URL(String(u));
    return x.protocol === "https:" || x.protocol === "http:" ? x.href : null;
  } catch {
    return null;
  }
}

/** Build DOM safely: strings become text nodes, never HTML. */
function h(tag, attrs = {}, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k === "class") el.className = v;
    else if (k === "href" || k === "src") {
      const s = safeUrl(v);
      if (s) el.setAttribute(k, s);
    } else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "dataset") Object.assign(el.dataset, v);
    else el.setAttribute(k, v === true ? "" : String(v));
  }
  for (const kid of kids.flat()) {
    if (kid == null || kid === false) continue;
    el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  }
  return el;
}

const ext = (href, text) => h("a", { href, target: "_blank", rel: "noopener noreferrer" }, text);

function fmtDate(v) {
  if (v == null || v === "") return null;
  let d;
  if (typeof v === "number") d = new Date(v < 1e12 ? v * 1000 : v); // seconds or ms
  else d = new Date(v);
  return isNaN(d) ? String(v) : d.toISOString().slice(0, 10);
}

function htmlToText(html) {
  if (!html) return "";
  // DOMParser builds an inert document: no scripts run, no images load.
  return new DOMParser().parseFromString(String(html), "text/html").body.textContent.trim();
}

const clip = (s, n = 220) => (s && s.length > n ? s.slice(0, n - 1) + "…" : s);
const plural = (n, w) => `${n} ${w}${n === 1 ? "" : "s"}`;

// ======================================================================
// hashing (email → Gravatar)
// ======================================================================
async function sha256Hex(str) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(str));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

/** Minimal MD5 (RFC 1321) over UTF-8 bytes. Web Crypto has no MD5. */
const MD5_K = Array.from({ length: 64 }, (_, i) => Math.floor(Math.abs(Math.sin(i + 1)) * 2 ** 32) >>> 0);
const MD5_S = [7, 12, 17, 22, 5, 9, 14, 20, 4, 11, 16, 23, 6, 10, 15, 21];
function md5(str) {
  const bytes = new TextEncoder().encode(str);
  const len = bytes.length;
  const nWords = (((len + 8) >>> 6) + 1) * 16;
  const w = new Uint32Array(nWords);
  for (let i = 0; i < len; i++) w[i >> 2] |= bytes[i] << ((i % 4) * 8);
  w[len >> 2] |= 0x80 << ((len % 4) * 8);
  w[nWords - 2] = (len * 8) >>> 0;
  w[nWords - 1] = Math.floor(len / 0x20000000);
  let a0 = 0x67452301, b0 = 0xefcdab89, c0 = 0x98badcfe, d0 = 0x10325476;
  for (let o = 0; o < nWords; o += 16) {
    let A = a0, B = b0, C = c0, D = d0;
    for (let i = 0; i < 64; i++) {
      let F, g;
      if (i < 16) { F = (B & C) | (~B & D); g = i; }
      else if (i < 32) { F = (D & B) | (~D & C); g = (5 * i + 1) % 16; }
      else if (i < 48) { F = B ^ C ^ D; g = (3 * i + 5) % 16; }
      else { F = C ^ (B | ~D); g = (7 * i) % 16; }
      F = (F + A + MD5_K[i] + w[o + g]) >>> 0;
      const s = MD5_S[(i >> 4) * 4 + (i % 4)];
      A = D; D = C; C = B;
      B = (B + ((F << s) | (F >>> (32 - s)))) >>> 0;
    }
    a0 = (a0 + A) >>> 0; b0 = (b0 + B) >>> 0; c0 = (c0 + C) >>> 0; d0 = (d0 + D) >>> 0;
  }
  return [a0, b0, c0, d0]
    .map((x) => [0, 8, 16, 24].map((s) => ((x >>> s) & 255).toString(16).padStart(2, "0")).join(""))
    .join("");
}

// ======================================================================
// input parsing & classification
// ======================================================================
const RE = {
  username: /^[A-Za-z0-9._-]{1,64}$/,
  email: /^[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+)*@(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+(?:[A-Za-z]{2,63}|xn--[A-Za-z0-9-]{2,59})$/,
  ipv4: /^(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/,
  domain: /^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$/,
  looksUrl: /^(?:[a-z][a-z0-9+.-]*:\/\/|www\.)/i,
};

// profile URLs pasted instead of handles: host → (path parts, URL) → handle
const PROFILE_HOSTS = {
  "github.com": (p) => p[0],
  "gitlab.com": (p) => p[0],
  "x.com": (p) => p[0],
  "twitter.com": (p) => p[0],
  "instagram.com": (p) => p[0],
  "facebook.com": (p) => (p[0] === "profile.php" ? null : p[0]),
  "threads.net": (p) => p[0]?.replace(/^@/, ""),
  "tiktok.com": (p) => (p[0]?.startsWith("@") ? p[0].slice(1) : null),
  "youtube.com": (p) => (p[0]?.startsWith("@") ? p[0].slice(1) : null),
  "medium.com": (p) => (p[0]?.startsWith("@") ? p[0].slice(1) : null),
  "t.me": (p) => p[0],
  "reddit.com": (p) => (p[0] === "user" || p[0] === "u" ? p[1] : null),
  "old.reddit.com": (p) => (p[0] === "user" || p[0] === "u" ? p[1] : null),
  "linkedin.com": (p) => (p[0] === "in" ? p[1] : null),
  "chess.com": (p) => (p[0] === "member" ? p[1] : null),
  "lichess.org": (p) => (p[0] === "@" ? p[1] : null),
  "keybase.io": (p) => p[0],
  "npmjs.com": (p) => (p[0]?.startsWith("~") ? p[0].slice(1) : null),
  "twitch.tv": (p) => p[0],
  "news.ycombinator.com": (p, u) => (p[0] === "user" ? u.searchParams.get("id") : null),
};
const RESERVED_PATHS = new Set(["settings", "orgs", "explore", "search", "login", "signup", "home", "about", "help", "p", "reel", "watch", "share", "intent", "i"]);

function normIPv6(v) {
  const s = v.replace(/^\[|\]$/g, "").replace(/%.*$/, "");
  if (!s.includes(":") || !/^[0-9a-f:.]+$/i.test(s)) return null;
  try {
    return new URL(`http://[${s}]/`).hostname.slice(1, -1);
  } catch {
    return null;
  }
}

function asDomain(v) {
  if (/[@:/?#\\\s[\]%]/.test(v)) return null; // stops "user@host" or "a:b@host" being parsed as URL userinfo
  let d = v.toLowerCase().replace(/\.$/, "");
  try {
    d = new URL(`http://${d}/`).hostname; // IDN → punycode, validates characters
  } catch {
    return null;
  }
  return RE.domain.test(d) ? d : null;
}

/**
 * classify(raw, forced) → { type, value, display, note, ... } or { error }
 * forced: "auto" | "username" | "email" | "domain" | "ip"
 */
function classify(raw, forced = "auto") {
  let v = String(raw ?? "").normalize("NFKC").replace(/[​-‍﻿]/g, "").trim();
  if (!v) return { error: "Enter a username, email, domain or IP address." };
  if (v.length > 320) return { error: "That's too long to be a valid target." };
  v = v.replace(/^mailto:/i, "");
  let note = null;
  let fromUrl = false;

  // pasted URL → handle or hostname
  if (RE.looksUrl.test(v) || (forced !== "email" && !v.includes("@") && /^[^\s/]+\.[a-z]{2,}\/\S*/i.test(v))) {
    let url;
    try {
      url = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(v) ? v : `https://${v}`);
    } catch {
      return { error: "That looks like a URL but couldn't be parsed." };
    }
    if (!/^https?:$/.test(url.protocol)) return { error: `Only http(s) URLs are supported, not ${url.protocol}` };
    fromUrl = true;
    const host = url.hostname.toLowerCase().replace(/^(www|m|mobile)\./, "");
    const parts = url.pathname.split("/").filter(Boolean).map(decodeURIComponent);
    const pick = PROFILE_HOSTS[host];
    const handle = pick && parts.length ? pick(parts, url) : null;
    if ((forced === "auto" || forced === "username") && handle && !RESERVED_PATHS.has(handle.toLowerCase())) {
      v = handle;
      forced = "username";
      note = `Handle taken from the ${host} URL`;
    } else if (forced === "username") {
      return { error: `Couldn't find a username in that ${host} URL.` };
    } else {
      const ip6 = url.hostname.startsWith("[") ? normIPv6(url.hostname) : null;
      v = ip6 || url.hostname;
      if (parts.length || url.port) note = "Path, port and query stripped from the URL";
    }
  }

  const tryEmail = () => {
    const e = v.toLowerCase();
    if (!RE.email.test(e)) return null;
    const [local, domain] = e.split("@");
    if (local.length > 64 || e.length > 254) return null;
    return { type: "email", value: e, local, domain };
  };
  const tryIP = () => {
    if (RE.ipv4.test(v)) return { type: "ip", value: v, version: 4 };
    const six = normIPv6(v);
    return six ? { type: "ip", value: six, version: 6 } : null;
  };
  const tryDomain = () => {
    const d = asDomain(v);
    return d ? { type: "domain", value: d } : null;
  };
  const tryUser = () => {
    if (/\s/.test(v.replace(/^@/, ""))) return null;
    const u = v.replace(/^@+/, "");
    return RE.username.test(u) ? { type: "username", value: u } : null;
  };

  let out = null;
  if (forced === "email") out = tryEmail() || { error: "That isn't a valid email address." };
  else if (forced === "ip") out = tryIP() || { error: "That isn't a valid IPv4 or IPv6 address." };
  else if (forced === "domain") out = tryDomain() || { error: "That isn't a valid domain name." };
  else if (forced === "username")
    out = tryUser() || { error: "Usernames can only contain letters, digits, dots, underscores and hyphens (max 64)." };
  else {
    if (v.startsWith("@") && !v.slice(1).includes("@")) out = tryUser();
    if (!out && v.includes("@")) return tryEmail() || { error: "That looks like an email address but isn't valid." };
    out = out || tryIP() || tryDomain() || tryUser();
    if (out?.type === "username" && /^[\d.]+$/.test(out.value) && out.value.includes(".")) return { error: "That isn't a valid IPv4 address." };
    if (!out) {
      if (v.includes("@")) return { error: "That looks like an email address but isn't valid." };
      if (/\s/.test(v)) return { error: "Targets can't contain spaces. For a person's full name, use the local engine (name: prefix)." };
      return { error: "Couldn't recognise that as a username, email, domain or IP." };
    }
    const COMMON_TLDS = /\.(com|org|net|io|in|co|uk|de|edu|gov|dev|app|ai|me|info|xyz|us|ca|au|fr|jp|ru|br|nl|eu|es|it|ch|se|tech|site|online|cloud|gg|tv)$/;
    if (out.type === "domain" && !fromUrl && !COMMON_TLDS.test(out.value) && tryUser()) {
      note = note || "Read as a domain. If it's a username with a dot, choose 'username' in the type menu.";
    }
  }
  if (out && !out.error && note) out.note = note;
  return out;
}

// ======================================================================
// network
// ======================================================================
/**
 * getJSON(url, opts) never throws. Returns
 *   { status, ok, ms, json, text, headers }            on any HTTP response
 *   { status: 0, ms, error: "TIMEOUT"|"NETWORK"|"CANCELLED", message }
 * NETWORK covers CORS refusals, DNS failures, ad-blockers and offline.
 */
async function getJSON(url, { timeout = TIMEOUT_MS, headers, signal } = {}) {
  const ctrl = new AbortController();
  let timedOut = false;
  const timer = setTimeout(() => { timedOut = true; ctrl.abort(); }, timeout);
  const onAbort = () => ctrl.abort();
  signal?.addEventListener("abort", onAbort, { once: true });
  const t0 = performance.now();
  const ms = () => Math.round(performance.now() - t0);
  try {
    const res = await fetch(url, {
      method: "GET", mode: "cors", credentials: "omit", referrerPolicy: "no-referrer", redirect: "follow",
      headers, signal: ctrl.signal,
    });
    const text = await res.text();
    let json;
    try { json = text ? JSON.parse(text) : null; } catch { json = undefined; }
    return { status: res.status, ok: res.ok, ms: ms(), json, text, headers: res.headers, finalUrl: res.url };
  } catch (e) {
    if (timedOut) return { status: 0, ms: ms(), error: "TIMEOUT", timeout };
    if (signal?.aborted) return { status: 0, ms: ms(), error: "CANCELLED" };
    return { status: 0, ms: ms(), error: "NETWORK", message: e?.message || String(e) };
  } finally {
    clearTimeout(timer);
    signal?.removeEventListener("abort", onAbort);
  }
}

/** Image probe: works where fetch() can't read the response (no CORS needed). */
function probeImage(src, timeout = TIMEOUT_MS) {
  return new Promise((resolve) => {
    const img = new Image();
    const t0 = performance.now();
    const done = (status) => { clearTimeout(timer); img.onload = img.onerror = null; resolve({ status, ms: Math.round(performance.now() - t0) }); };
    const timer = setTimeout(() => { img.src = ""; done("TIMEOUT"); }, timeout);
    img.referrerPolicy = "no-referrer";
    img.onload = () => done("LOADED");
    img.onerror = () => done("FAILED");
    img.src = src;
  });
}

// ======================================================================
// result objects
// ======================================================================
/**
 * kind: "account" | "infra" | "pivot"
 * confidence: HIGH | MEDIUM | LOW | NA  (how sure we are about *this status*,
 *   not about whether two accounts belong to the same person)
 */
function result(mod, status, o = {}) {
  return {
    id: o.id || mod.id,
    source: o.source || mod.name,
    host: o.host || mod.host,
    kind: mod.kind,
    status,
    http: o.http ?? null,
    ms: o.ms ?? null,
    summary: o.summary || "",
    url: o.url || null,
    avatar: o.avatar || null,
    facts: (o.facts || []).filter(([, val]) => val !== null && val !== undefined && val !== "" && !(Array.isArray(val) && !val.length)),
    list: o.list?.length ? o.list : null,
    links: o.links || null,
    dorks: o.dorks || null,
    confidence: o.confidence || (status === "FOUND" || status === "NOT_FOUND" ? "HIGH" : "NA"),
    endpoint: o.endpoint || null,
    raw: o.raw === undefined ? null : o.raw,
  };
}

/** Map a failed / unexpected response to RATE_LIMITED / TIMEOUT / ERROR. Never NOT_FOUND. */
function failure(mod, r, endpoint, extra = {}) {
  const base = { http: r.status || null, ms: r.ms, endpoint, raw: r.json ?? (r.text ? clip(r.text, 2000) : r.message || null), ...extra };
  if (r.error === "TIMEOUT") return result(mod, "TIMEOUT", { ...base, summary: `No answer within ${(r.timeout || TIMEOUT_MS) / 1000}s. Status unknown, so this isn't counted as not found.` });
  if (r.error === "NETWORK")
    return result(mod, "ERROR", { ...base, summary: "The browser blocked or couldn't complete the request (CORS policy, an ad or tracker blocker, or no connection). Status unknown." });
  if (r.error === "CANCELLED") return result(mod, "ERROR", { ...base, summary: "Cancelled." });
  if (r.status === 429) return result(mod, "RATE_LIMITED", { ...base, summary: "Rate limited (HTTP 429). Try again in a few minutes." });
  if (r.status >= 500) return result(mod, "ERROR", { ...base, summary: `The service had an error (HTTP ${r.status}). Try again later.` });
  if (r.ok && r.json === undefined) return result(mod, "ERROR", { ...base, summary: "The service replied, but not with the JSON this check expects." });
  return result(mod, "ERROR", { ...base, summary: `Unexpected reply (HTTP ${r.status}).` });
}

const offline = (mod, summary, extra = {}) => result(mod, "NOT_FOUND", { summary, ms: 0, confidence: "HIGH", ...extra });

// ======================================================================
// MODULE A: usernames (CORS-enabled public APIs)
// ======================================================================
const USER_MODULES = [
  {
    id: "github", name: "GitHub", host: "api.github.com", kind: "account",
    async run(u, sig) {
      const ep = `https://api.github.com/users/${enc(u)}`;
      const r = await getJSON(ep, { signal: sig, headers: ghHeaders() });
      const j = r.json;
      if (r.status === 200 && j?.login) {
        return result(this, "FOUND", {
          http: 200, ms: r.ms, endpoint: ep, raw: j, url: j.html_url, avatar: j.avatar_url,
          summary: [j.name, j.bio && `"${clip(j.bio, 160)}"`].filter(Boolean).join(" · ") || `${j.type} @${j.login}`,
          confidence: j.login.toLowerCase() === u.toLowerCase() ? "HIGH" : "MEDIUM",
          facts: [["type", j.type], ["repos", j.public_repos], ["followers", j.followers], ["joined", fmtDate(j.created_at)],
            ["location", j.location], ["company", j.company], ["blog", j.blog], ["twitter", j.twitter_username && "@" + j.twitter_username]],
        });
      }
      if (r.status === 404) return result(this, "NOT_FOUND", { http: 404, ms: r.ms, endpoint: ep, raw: j, summary: "No GitHub user or organisation with this login." });
      if (r.status === 403 || r.status === 429) {
        const reset = Number(r.headers?.get("x-ratelimit-reset"));
        const when = reset ? ` Resets at ${new Date(reset * 1000).toLocaleTimeString()}.` : "";
        if (r.status === 401) return result(this, "ERROR", { http: 401, ms: r.ms, endpoint: ep, raw: j, summary: "GitHub rejected the token. Check it under API keys, or clear it." });
        return result(this, "RATE_LIMITED", { http: r.status, ms: r.ms, endpoint: ep, raw: j,
          summary: `GitHub allows 60 anonymous API calls an hour per IP address. Add a free token under API keys to get 5,000.${when}` });
      }
      return failure(this, r, ep);
    },
  },
  {
    id: "gitlab", name: "GitLab", host: "gitlab.com", kind: "account",
    async run(u, sig) {
      const ep = `https://gitlab.com/api/v4/users?username=${enc(u)}`;
      const r = await getJSON(ep, { signal: sig });
      if (r.status === 200 && Array.isArray(r.json)) {
        const m = r.json.find((x) => x.username?.toLowerCase() === u.toLowerCase());
        if (!m) return result(this, "NOT_FOUND", { http: 200, ms: r.ms, endpoint: ep, raw: r.json, summary: "No GitLab user with exactly this username." });
        return result(this, "FOUND", {
          http: 200, ms: r.ms, endpoint: ep, raw: m, url: m.web_url, avatar: m.avatar_url,
          summary: m.name || `@${m.username}`,
          facts: [["state", m.state], ["bot", m.bot ? "yes" : null], ["locked", m.locked ? "yes" : null]],
        });
      }
      return failure(this, r, ep);
    },
  },
  {
    id: "reddit", name: "Reddit", host: "www.reddit.com", kind: "account",
    async run(u, sig) {
      if (u.length < 3 || u.length > 20 || /[^A-Za-z0-9_-]/.test(u))
        return offline(this, "Not a valid Reddit username (3–20 letters, digits, _ or -), so it can't exist.");
      const ep = `https://www.reddit.com/user/${enc(u)}/about.json?raw_json=1`;
      const r = await getJSON(ep, { signal: sig });
      const d = r.json?.data;
      if (r.status === 200 && d?.name) {
        if (d.is_suspended)
          return result(this, "FOUND", { http: 200, ms: r.ms, endpoint: ep, raw: r.json, url: `https://www.reddit.com/user/${d.name}`,
            summary: "Account exists but is suspended.", confidence: "HIGH" });
        return result(this, "FOUND", {
          http: 200, ms: r.ms, endpoint: ep, raw: r.json, url: `https://www.reddit.com/user/${d.name}`,
          avatar: (d.snoovatar_img || d.icon_img || "").split("?")[0] || null,
          summary: d.subreddit?.public_description ? `"${clip(d.subreddit.public_description, 160)}"` : `u/${d.name}`,
          facts: [["karma", d.total_karma ?? (d.link_karma ?? 0) + (d.comment_karma ?? 0)], ["joined", fmtDate(d.created_utc)],
            ["verified email", d.has_verified_email ? "yes" : null], ["moderator", d.is_mod ? "yes" : null]],
        });
      }
      if (r.status === 404) return result(this, "NOT_FOUND", { http: 404, ms: r.ms, endpoint: ep, raw: r.json, summary: "No Reddit account with this name (or it was deleted)." });
      if (r.status === 403)
        return result(this, "ERROR", { http: 403, ms: r.ms, endpoint: ep, raw: r.json,
          summary: "Reddit refused the request (it often blocks anonymous browser API calls). Status unknown." });
      return failure(this, r, ep);
    },
  },
  {
    id: "hackernews", name: "Hacker News", host: "hacker-news.firebaseio.com", kind: "account",
    async run(u, sig) {
      if (u.length < 2 || u.length > 15 || /[^A-Za-z0-9_-]/.test(u))
        return offline(this, "Not a valid Hacker News username (2–15 letters, digits, _ or -), so it can't exist.");
      const ep = `https://hacker-news.firebaseio.com/v0/user/${enc(u)}.json`;
      const r = await getJSON(ep, { signal: sig });
      if (r.status === 200 && r.json === null)
        return result(this, "NOT_FOUND", { http: 200, ms: r.ms, endpoint: ep, raw: null, summary: "No Hacker News user with this ID. HN IDs are case-sensitive." });
      if (r.status === 200 && r.json?.id) {
        const j = r.json;
        return result(this, "FOUND", {
          http: 200, ms: r.ms, endpoint: ep, raw: j, url: `https://news.ycombinator.com/user?id=${enc(j.id)}`,
          summary: j.about ? `"${clip(htmlToText(j.about), 180)}"` : `HN user ${j.id}`,
          facts: [["karma", j.karma], ["joined", fmtDate(j.created)], ["submissions", j.submitted?.length]],
        });
      }
      return failure(this, r, ep);
    },
  },
  {
    id: "chesscom", name: "Chess.com", host: "api.chess.com", kind: "account",
    async run(u, sig) {
      if (u.length < 3 || u.length > 25 || /[^A-Za-z0-9_-]/.test(u))
        return offline(this, "Not a valid Chess.com username (3–25 letters, digits, _ or -), so it can't exist.");
      const ep = `https://api.chess.com/pub/player/${enc(u.toLowerCase())}`;
      const r = await getJSON(ep, { signal: sig });
      const j = r.json;
      if (r.status === 200 && j?.username) {
        return result(this, "FOUND", {
          http: 200, ms: r.ms, endpoint: ep, raw: j, url: j.url, avatar: j.avatar,
          summary: [j.name, j.title].filter(Boolean).join(" · ") || j.username,
          facts: [["status", j.status], ["country", j.country?.split("/").pop()], ["joined", fmtDate(j.joined)],
            ["last online", fmtDate(j.last_online)], ["followers", j.followers], ["league", j.league]],
        });
      }
      if (r.status === 404 || r.status === 410) return result(this, "NOT_FOUND", { http: r.status, ms: r.ms, endpoint: ep, raw: j, summary: "No Chess.com player with this username." });
      return failure(this, r, ep);
    },
  },
  {
    id: "lichess", name: "Lichess", host: "lichess.org", kind: "account",
    async run(u, sig) {
      if (u.length < 2 || u.length > 30 || /[^A-Za-z0-9_-]/.test(u))
        return offline(this, "Not a valid Lichess username (2–30 letters, digits, _ or -), so it can't exist.");
      const ep = `https://lichess.org/api/user/${enc(u)}`;
      const r = await getJSON(ep, { signal: sig, headers: { Accept: "application/json" } });
      const j = r.json;
      if (r.status === 200 && j?.id) {
        const perfs = Object.entries(j.perfs || {})
          .filter(([, p]) => p?.games > 0 && p.rating)
          .sort((a, b) => b[1].games - a[1].games)
          .slice(0, 4)
          .map(([k, p]) => `${k} ${p.rating}`);
        const state = j.disabled ? "Account closed." : j.tosViolation ? "Flagged for a terms-of-service violation." : null;
        return result(this, "FOUND", {
          http: 200, ms: r.ms, endpoint: ep, raw: j, url: j.url || `https://lichess.org/@/${j.username}`,
          summary: state || (j.profile?.bio ? `"${clip(j.profile.bio, 160)}"` : j.profile?.realName || j.username),
          facts: [["joined", fmtDate(j.createdAt)], ["last seen", fmtDate(j.seenAt)], ["games", j.count?.all],
            ["ratings", perfs.join(", ")], ["flag", j.profile?.flag || j.profile?.country], ["title", j.title]],
        });
      }
      if (r.status === 404) return result(this, "NOT_FOUND", { http: 404, ms: r.ms, endpoint: ep, raw: j, summary: "No Lichess user with this username." });
      return failure(this, r, ep);
    },
  },
  {
    id: "keybase", name: "Keybase", host: "keybase.io", kind: "account",
    async run(u, sig) {
      const ep = `https://keybase.io/_/api/1.0/user/lookup.json?usernames=${enc(u)}&fields=basics,profile,proofs_summary,pictures`;
      const r = await getJSON(ep, { signal: sig });
      const j = r.json;
      if (r.status === 200 && j?.status) {
        const them = j.them?.[0];
        if (j.status.code === 0 && them) {
          const proofs = (them.proofs_summary?.all || []).map((p) => `${p.proof_type}: ${p.nametag}${p.state === 1 ? "" : " (unverified)"}`);
          return result(this, "FOUND", {
            http: 200, ms: r.ms, endpoint: ep, raw: them, url: `https://keybase.io/${them.basics?.username || u}`,
            avatar: them.pictures?.primary?.url,
            summary: [them.profile?.full_name, them.profile?.bio && `"${clip(them.profile.bio, 140)}"`].filter(Boolean).join(" · ") || them.basics?.username,
            facts: [["joined", fmtDate(them.basics?.ctime)], ["location", them.profile?.location], ["proofs", proofs.length]],
            list: proofs,
          });
        }
        if ((j.status.code === 0 && Array.isArray(j.them) && !them) || j.status.code === 205 || j.status.code === 100)
          return result(this, "NOT_FOUND", { http: 200, ms: r.ms, endpoint: ep, raw: j,
            summary: j.status.code === 100 ? "Not a valid Keybase username, so it can't exist." : "No Keybase user with this name." });
      }
      return failure(this, r, ep);
    },
  },
  {
    id: "npm", name: "npm", host: "registry.npmjs.org", kind: "account",
    async run(u, sig) {
      const ep = `https://registry.npmjs.org/-/v1/search?text=${enc("maintainer:" + u)}&size=50`;
      const r = await getJSON(ep, { signal: sig });
      if (r.status === 200 && Array.isArray(r.json?.objects)) {
        const lc = u.toLowerCase();
        const pk = r.json.objects.map((o) => o.package);
        const mine = pk.filter((p) => p.publisher?.username?.toLowerCase() === lc || p.maintainers?.some((m) => m.username?.toLowerCase() === lc));
        if (!pk.length)
          return result(this, "NOT_FOUND", { http: 200, ms: r.ms, endpoint: ep, raw: r.json, confidence: "LOW",
            summary: "No packages maintained by this username. An npm account with no packages wouldn't show up here." });
        return result(this, "FOUND", {
          http: 200, ms: r.ms, endpoint: ep, raw: r.json, url: `https://www.npmjs.com/~${enc(u.toLowerCase())}`,
          confidence: mine.length ? "HIGH" : "MEDIUM",
          summary: `Maintains ${plural(r.json.total ?? pk.length, "package")}${mine.length ? "" : " (search match, maintainer name not confirmed)"}`,
          list: (mine.length ? mine : pk).slice(0, 25).map((p) => `${p.name}@${p.version}${p.description ? ": " + clip(p.description, 70) : ""}`),
        });
      }
      return failure(this, r, ep);
    },
  },
  {
    id: "pypi", name: "PyPI", host: "pypi.org", kind: "account",
    async run(u, sig) {
      const ep = `https://pypi.org/pypi/${enc(u)}/json`;
      const r = await getJSON(ep, { signal: sig });
      if (r.status === 200 && r.json?.info) {
        const i = r.json.info;
        return result(this, "FOUND", {
          http: 200, ms: r.ms, endpoint: ep, raw: i, url: i.project_url || `https://pypi.org/project/${enc(u)}/`, confidence: "LOW",
          summary: `A PyPI project with this name exists${i.summary ? `: "${clip(i.summary, 120)}"` : ""}. PyPI has no public user API, so this matches a package, not necessarily an account.`,
          facts: [["author", i.author || i.maintainer], ["version", i.version], ["home", i.home_page || i.project_urls?.Homepage]],
        });
      }
      if (r.status === 404)
        return result(this, "NOT_FOUND", { http: 404, ms: r.ms, endpoint: ep, raw: r.json, confidence: "LOW",
          summary: "No PyPI project with this name. PyPI user accounts can't be checked from a browser." });
      return failure(this, r, ep);
    },
  },
];

// ======================================================================
// MODULE B: email & domain intelligence
// ======================================================================
const GRAVATAR = {
  id: "gravatar", name: "Gravatar", host: "gravatar.com", kind: "account",
  async run(t, sig) {
    const avatarUrl = `https://www.gravatar.com/avatar/${t.md5}?d=404&s=160`;
    const [img, v3] = await Promise.all([
      probeImage(avatarUrl),
      getJSON(`https://api.gravatar.com/v3/profiles/${t.sha256}`, { signal: sig }),
    ]);
    let prof = v3, ep = `https://api.gravatar.com/v3/profiles/${t.sha256}`, legacy = false;
    if (v3.error === "NETWORK") {
      // older public profile endpoint, keyed by MD5
      ep = `https://en.gravatar.com/${t.md5}.json`;
      prof = await getJSON(ep, { signal: sig });
      legacy = true;
    }
    const hasAvatar = img.status === "LOADED";
    const p = legacy ? prof.json?.entry?.[0] : prof.json;
    if (prof.status === 200 && p && (p.display_name || p.displayName || p.profile_url || p.profileUrl)) {
      const accounts = legacy
        ? [...(p.accounts || []).map((a) => `${a.shortname || a.domain}: ${a.url}`), ...(p.urls || []).map((x) => `link: ${x.value}`)]
        : [...(p.verified_accounts || []).map((a) => `${a.service_label || a.service_type}: ${a.url}`), ...(p.links || []).map((x) => `link: ${x.url}`)];
      return result(this, "FOUND", {
        http: 200, ms: Math.max(img.ms, prof.ms), endpoint: ep, raw: p,
        url: p.profile_url || p.profileUrl, avatar: hasAvatar ? `https://www.gravatar.com/avatar/${t.md5}?s=160` : p.avatar_url || p.thumbnailUrl,
        summary: [p.display_name || p.displayName, p.job_title, p.company].filter(Boolean).join(" · ") + " (public Gravatar profile)",
        facts: [["location", p.location || p.currentLocation], ["pronouns", p.pronouns], ["avatar", hasAvatar ? "custom" : "none"],
          ["about", clip(p.description || p.aboutMe, 120)]],
        list: accounts,
      });
    }
    const profileMissing = prof.status === 404;
    if (hasAvatar)
      return result(this, "FOUND", {
        http: prof.status || null, ms: img.ms, endpoint: avatarUrl, raw: { avatar: avatarUrl, profile_http: prof.status || prof.error },
        avatar: `https://www.gravatar.com/avatar/${t.md5}?s=160`, url: `https://www.gravatar.com/avatar/${t.md5}?s=400`,
        confidence: "HIGH", summary: `This email has a custom Gravatar picture${profileMissing ? " but no public profile" : ""}.`,
      });
    if (img.status === "FAILED" && (profileMissing || prof.error))
      return result(this, "NOT_FOUND", { http: prof.status || null, ms: img.ms, endpoint: avatarUrl, confidence: profileMissing ? "HIGH" : "MEDIUM",
        raw: { avatar_probe: "404", profile: prof.status || prof.error }, summary: "No Gravatar picture or profile for this email." });
    if (img.status === "TIMEOUT") return failure(this, { status: 0, ms: img.ms, error: "TIMEOUT" }, avatarUrl);
    return failure(this, prof, ep);
  },
};


// --- email → accounts ---------------------------------------------------
function githubLimited(mod, r, ep) {
  if (r.status === 401) return result(mod, "ERROR", { http: 401, ms: r.ms, endpoint: ep, raw: r.json, summary: "GitHub rejected the token. Check it under API keys, or clear it." });
  if (r.status === 403 || r.status === 429) {
    const reset = Number(r.headers?.get("x-ratelimit-reset"));
    const when = reset ? ` Resets at ${new Date(reset * 1000).toLocaleTimeString()}.` : "";
    return result(mod, "RATE_LIMITED", { http: r.status, ms: r.ms, endpoint: ep, raw: r.json,
      summary: `GitHub search allows about 10 anonymous searches a minute (30 with a token). Use "Retry failed" in a minute.${when}` });
  }
  return null;
}

const GH_COMMITS = {
  id: "gh-commits", name: "GitHub commits", host: "api.github.com", kind: "account",
  async run(t, sig) {
    const ep = `https://api.github.com/search/commits?q=${enc(`author-email:${t.value}`)}&per_page=100&sort=author-date&order=desc`;
    const r = await getJSON(ep, { signal: sig, headers: ghHeaders() });
    if (r.status === 200 && typeof r.json?.total_count === "number") {
      const items = r.json.items || [];
      if (!r.json.total_count)
        return result(this, "NOT_FOUND", { http: 200, ms: r.ms, endpoint: ep, raw: r.json, confidence: "MEDIUM",
          summary: "No public commits authored with this email. It could still be on a GitHub account set to keep its email private." });
      const logins = new Map();
      const names = new Set();
      const repos = new Set();
      for (const it of items) {
        if (it.author?.login) logins.set(it.author.login, it.author);
        if (it.commit?.author?.name) names.add(it.commit.author.name);
        if (it.repository?.full_name) repos.add(it.repository.full_name);
      }
      const first = [...logins.values()][0];
      const dates = items.map((i) => i.commit?.author?.date).filter(Boolean).sort();
      return result(this, "FOUND", {
        http: 200, ms: r.ms, endpoint: ep, raw: r.json, confidence: logins.size ? "HIGH" : "MEDIUM",
        url: first?.html_url || `https://github.com/search?q=${enc("author-email:" + t.value)}&type=commits`, avatar: first?.avatar_url,
        summary: `Author of ${plural(r.json.total_count, "public commit")}${logins.size ? `, linked to GitHub ${logins.size > 1 ? "accounts" : "account"} ${[...logins.keys()].map((l) => "@" + l).join(", ")}` : " (email not linked to a GitHub account)"}`,
        facts: [["names used", [...names].slice(0, 5).join(", ")], ["latest", fmtDate(dates.at(-1))], ["earliest seen", fmtDate(dates[0])]],
        list: [...repos].slice(0, 30),
      });
    }
    return githubLimited(this, r, ep) || failure(this, r, ep);
  },
};

const GH_USER_EMAIL = {
  id: "gh-user-email", name: "GitHub profile email", host: "api.github.com", kind: "account",
  async run(t, sig) {
    const ep = `https://api.github.com/search/users?q=${enc(`${t.value} in:email`)}`;
    const r = await getJSON(ep, { signal: sig, headers: ghHeaders() });
    if (r.status === 200 && typeof r.json?.total_count === "number") {
      const users = r.json.items || [];
      if (!users.length)
        return result(this, "NOT_FOUND", { http: 200, ms: r.ms, endpoint: ep, raw: r.json, confidence: "LOW",
          summary: "No GitHub profile shows this as its public email (most people keep it hidden)." });
      return result(this, "FOUND", {
        http: 200, ms: r.ms, endpoint: ep, raw: r.json, url: users[0].html_url, avatar: users[0].avatar_url,
        summary: `Public email on ${users.map((u) => "@" + u.login).join(", ")}`,
      });
    }
    return githubLimited(this, r, ep) || failure(this, r, ep);
  },
};

const OPENPGP = {
  id: "openpgp", name: "OpenPGP keys", host: "keys.openpgp.org", kind: "account",
  async run(t, sig) {
    const ep = `https://keys.openpgp.org/vks/v1/by-email/${enc(t.value)}`;
    const r = await getJSON(ep, { signal: sig });
    if (r.status === 200 && /BEGIN PGP PUBLIC KEY BLOCK/.test(r.text || ""))
      return result(this, "FOUND", { http: 200, ms: r.ms, endpoint: ep, raw: clip(r.text, 4000),
        url: `https://keys.openpgp.org/search?q=${enc(t.value)}`,
        summary: "A PGP public key is published for this email (keys.openpgp.org only lists emails the owner has verified)." });
    if (r.status === 404)
      return result(this, "NOT_FOUND", { http: 404, ms: r.ms, endpoint: ep, raw: r.text || null, confidence: "MEDIUM", summary: "No verified PGP key for this email on keys.openpgp.org." });
    return failure(this, r, ep);
  },
};

// --- DNS over HTTPS ---------------------------------------------------
const DNS_TYPES = { A: 1, NS: 2, CNAME: 5, PTR: 12, MX: 15, TXT: 16, AAAA: 28 };

async function doh(name, type, sig) {
  const qs = `name=${enc(name)}&type=${type}`;
  const cf = `https://cloudflare-dns.com/dns-query?${qs}`;
  let r = await getJSON(cf, { signal: sig, headers: { Accept: "application/dns-json" } });
  if (!r.error && r.ok && r.json && typeof r.json.Status === "number") return { r, ep: cf, resolver: "Cloudflare 1.1.1.1" };
  const g = `https://dns.google/resolve?${qs}`;
  const r2 = await getJSON(g, { signal: sig });
  if (!r2.error && r2.ok && r2.json && typeof r2.json.Status === "number") return { r: r2, ep: g, resolver: "Google 8.8.8.8 (Cloudflare unavailable)" };
  return { r, ep: cf, resolver: null };
}

const unquoteTXT = (s) => String(s).replace(/^"|"$/g, "").replace(/"\s+"/g, "");

const TXT_TOKENS = [
  [/^google-site-verification=/i, "Google Search Console / Workspace"], [/^MS=ms\d+/i, "Microsoft 365"],
  [/^protonmail-verification=/i, "Proton Mail"], [/^facebook-domain-verification=/i, "Meta / Facebook"],
  [/^apple-domain-verification=/i, "Apple"], [/^atlassian-domain-verification=/i, "Atlassian"],
  [/^docusign=/i, "DocuSign"], [/^adobe-idp-site-verification=/i, "Adobe"], [/^stripe-verification=/i, "Stripe"],
  [/^ZOOM_verify_/i, "Zoom"], [/^slack-domain-verification=/i, "Slack"], [/^globalsign-domain-verification=/i, "GlobalSign"],
  [/^openai-domain-verification=/i, "OpenAI"], [/^anthropic-domain-verification/i, "Anthropic"], [/^miro-verification=/i, "Miro"],
  [/^dropbox-domain-verification=/i, "Dropbox"], [/^cisco-ci-domain-verification=/i, "Cisco Webex"], [/^zoho-verification=/i, "Zoho"],
  [/^yandex-verification:/i, "Yandex"], [/^have-i-been-pwned-verification=/i, "Have I Been Pwned"], [/^onetrust-domain-verification=/i, "OneTrust"],
  [/^hubspot-developer-verification=/i, "HubSpot"], [/^canva-site-verification=/i, "Canva"], [/^amazonses:/i, "Amazon SES"],
  [/^mailru-verification:/i, "Mail.ru"], [/^twilio-domain-verification=/i, "Twilio"], [/^postman-domain-verification=/i, "Postman"],
  [/^figma-domain-verification=/i, "Figma"], [/^yahoo-verification-key=/i, "Yahoo"], [/^globalsign-smime-dv=/i, "GlobalSign S/MIME"],
  [/^google-gws-recovery-domain-verification=/i, "Google Workspace"], [/^shopify-verification-code=/i, "Shopify"], [/^brevo-code:/i, "Brevo"], [/^notion-domain-verification=/i, "Notion"], [/^webexdomainverification/i, "Webex"],
];
const MX_PROVIDERS = [
  [/(aspmx\.l\.google\.com|googlemail\.com|google\.com)\.?$/i, "Google Workspace / Gmail"], [/(protection\.outlook\.com|outlook\.com)\.?$/i, "Microsoft 365 / Outlook"],
  [/protonmail\.ch\.?$/i, "Proton Mail"], [/zoho\.(com|eu|in)\.?$/i, "Zoho Mail"], [/mimecast\.com\.?$/i, "Mimecast"], [/pphosted\.com\.?$/i, "Proofpoint"],
  [/messagingengine\.com\.?$/i, "Fastmail"], [/secureserver\.net\.?$/i, "GoDaddy"], [/yahoodns\.net\.?$/i, "Yahoo"], [/icloud\.com\.?$/i, "iCloud Mail"],
  [/amazonaws\.com\.?$|amazonses\.com\.?$/i, "Amazon SES / WorkMail"], [/mailgun\.org\.?$/i, "Mailgun"], [/sendgrid\.net\.?$/i, "SendGrid"],
  [/barracudanetworks\.com\.?$/i, "Barracuda"], [/yandex\.(net|ru)\.?$/i, "Yandex Mail"], [/mx\.cloudflare\.net\.?$/i, "Cloudflare Email Routing"],
  [/improvmx\.com\.?$/i, "ImprovMX"], [/registrar-servers\.com\.?$/i, "Namecheap"], [/rediffmail\.com\.?$/i, "Rediffmail"],
];
const NS_PROVIDERS = [
  [/cloudflare\.com\.?$/i, "Cloudflare"], [/awsdns/i, "AWS Route 53"], [/azure-dns/i, "Azure DNS"], [/(googledomains|google)\.com\.?$/i, "Google Cloud DNS"],
  [/domaincontrol\.com\.?$/i, "GoDaddy"], [/registrar-servers\.com\.?$/i, "Namecheap"], [/nsone\.net\.?$/i, "NS1"], [/ultradns/i, "UltraDNS"],
  [/dynect\.net\.?$/i, "Dyn"], [/akam/i, "Akamai"], [/digitalocean\.com\.?$/i, "DigitalOcean"], [/vercel-dns\.com\.?$/i, "Vercel"],
  [/hostinger/i, "Hostinger"], [/wixdns\.net\.?$/i, "Wix"], [/squarespacedns/i, "Squarespace"], [/bigrock|dns\.com/i, "BigRock / Endurance"],
];
const tag = (list, s) => list.find(([re]) => re.test(s))?.[1] || null;

function dnsModule(type, label, nameFn = (d) => d) {
  return {
    id: `dns-${label.toLowerCase().replace(/\W+/g, "")}`, name: `DNS ${label}`, host: "DNS over HTTPS", kind: "infra",
    async run(domain, sig) {
      const qname = nameFn(domain);
      const { r, ep, resolver } = await doh(qname, type, sig);
      if (!resolver) return failure(this, r, ep);
      const j = r.json;
      const base = { http: r.status, ms: r.ms, endpoint: ep, raw: j };
      if (j.Status === 3) return result(this, "NOT_FOUND", { ...base, summary: `${qname} does not exist (NXDOMAIN).` });
      if (j.Status !== 0) return result(this, "ERROR", { ...base, summary: `Resolver returned DNS error code ${j.Status} (${j.Status === 2 ? "SERVFAIL" : "see raw"}).` });
      const ans = (j.Answer || []).filter((a) => a.type === DNS_TYPES[type]).map((a) => String(a.data));
      const cnames = (j.Answer || []).filter((a) => a.type === 5).map((a) => a.data);
      if (!ans.length)
        return result(this, "NOT_FOUND", { ...base, confidence: "HIGH", summary: `No ${type} records for ${qname}.${cnames.length ? " CNAME → " + cnames.join(" → ") : ""}` });
      return result(this, "INFO", { ...base, confidence: "HIGH", ...describeDNS(type, label, qname, ans, cnames, resolver) });
    },
  };
}

function describeDNS(type, label, qname, ans, cnames, resolver) {
  const via = `via ${resolver}`;
  const cn = cnames.length ? ` (CNAME → ${cnames.join(" → ")})` : "";
  if (type === "MX") {
    const mx = ans.map((a) => a.split(/\s+/)).map(([pref, host]) => ({ pref: Number(pref), host })).sort((a, b) => a.pref - b.pref);
    const provider = tag(MX_PROVIDERS, mx[0]?.host || "");
    return { summary: `${plural(mx.length, "mail server")}${provider ? ` · mail handled by ${provider}` : ""} · ${via}`, list: mx.map((m) => `${m.pref}  ${m.host}`), facts: [["provider", provider]] };
  }
  if (type === "NS") {
    const provider = tag(NS_PROVIDERS, ans[0] || "");
    return { summary: `${plural(ans.length, "name server")}${provider ? ` · DNS hosted by ${provider}` : ""} · ${via}`, list: ans.sort(), facts: [["provider", provider]] };
  }
  if (type === "TXT" && label === "DMARC") {
    const rec = ans.map(unquoteTXT).find((t) => /^v=DMARC1/i.test(t));
    if (!rec) return { summary: `TXT found at ${qname} but none is a DMARC record · ${via}`, list: ans.map(unquoteTXT) };
    const kv = Object.fromEntries(rec.split(";").map((x) => x.trim().split("=")).filter((x) => x.length === 2).map(([k, v]) => [k.toLowerCase(), v]));
    const pol = { none: "none (monitor only)", quarantine: "quarantine", reject: "reject" }[kv.p?.toLowerCase()] || kv.p;
    return { summary: `DMARC policy: ${pol || "not set"} · ${via}`, list: [rec], facts: [["policy", pol], ["subdomains", kv.sp], ["pct", kv.pct], ["reports to", kv.rua]] };
  }
  if (type === "TXT") {
    const txt = ans.map(unquoteTXT);
    const spf = txt.find((t) => /^v=spf1/i.test(t));
    const services = [...new Set(txt.map((t) => tag(TXT_TOKENS, t)).filter(Boolean))];
    const includes = spf ? [...spf.matchAll(/include:(\S+)/gi)].map((m) => m[1]) : [];
    return {
      summary: [`${plural(txt.length, "TXT record")}`, spf ? "SPF present" : "no SPF", services.length ? `verification tokens for ${services.join(", ")}` : null, via].filter(Boolean).join(" · "),
      facts: [["SPF all", spf?.match(/[~?+-]all\b/i)?.[0]], ["SPF includes", includes.join(", ")], ["services", services.join(", ")]],
      list: txt,
    };
  }
  if (type === "PTR") return { summary: `Reverse DNS: ${ans.join(", ")} · ${via}`, list: ans };
  return { summary: `${plural(ans.length, `${type} record`)}${cn} · ${via}`, list: ans };
}

// --- certificate transparency -----------------------------------------
const CRTSH = {
  id: "crtsh", name: "Certificate logs", host: "crt.sh", kind: "infra",
  async run(d, sig) {
    const ep = `https://crt.sh/?q=${enc("%." + d)}&output=json`;
    const r = await getJSON(ep, { signal: sig, timeout: SLOW_TIMEOUT_MS });
    if (r.status === 200 && Array.isArray(r.json)) return this.parse(d, r.json.map((c) => ({ names: String(c.name_value || "").split(/\n/), issuer: c.issuer_name, nb: c.not_before })), r, ep, "crt.sh");
    // fallback: Cert Spotter
    const ep2 = `https://api.certspotter.com/v1/issuances?domain=${enc(d)}&include_subdomains=true&expand=dns_names&expand=issuer`;
    const r2 = await getJSON(ep2, { signal: sig });
    if (r2.status === 200 && Array.isArray(r2.json))
      return this.parse(d, r2.json.map((c) => ({ names: c.dns_names || [], issuer: c.issuer?.friendly_name || c.issuer?.name, nb: c.not_before })), r2, ep2, "Cert Spotter (crt.sh unavailable)");
    return failure(this, r, ep);
  },
  parse(d, certs, r, ep, via) {
    const names = new Set();
    const issuers = new Map();
    let first = null;
    for (const c of certs) {
      for (let n of c.names) {
        n = n.trim().toLowerCase().replace(/^\*\./, "");
        if (n && (n === d || n.endsWith("." + d))) names.add(n);
      }
      const iss = (String(c.issuer || "").match(/O=("?)([^,"]+)\1/) || [])[2] || String(c.issuer || "").match(/CN=([^,]+)/)?.[1] || c.issuer;
      if (iss) issuers.set(iss, (issuers.get(iss) || 0) + 1);
      if (c.nb && (!first || c.nb < first)) first = c.nb;
    }
    const sorted = [...names].sort((a, b) => a.split(".").length - b.split(".").length || a.localeCompare(b));
    const topIss = [...issuers.entries()].sort((a, b) => b[1] - a[1]).slice(0, 4).map(([k, n]) => `${k} (${n})`).join(", ");
    if (!sorted.length)
      return result(this, "NOT_FOUND", { http: r.status, ms: r.ms, endpoint: ep, raw: { certificates: certs.length }, confidence: "MEDIUM", summary: `No certificates logged for ${d} (via ${via}).` });
    const shown = sorted.slice(0, 300);
    return result(this, "INFO", {
      http: r.status, ms: r.ms, endpoint: ep, confidence: "HIGH", url: `https://crt.sh/?q=${enc("%." + d)}`,
      raw: { source: via, certificates: certs.length, unique_hostnames: sorted.length, issuers: Object.fromEntries(issuers), hostnames: sorted },
      summary: `${plural(sorted.length, "unique hostname")} from ${plural(certs.length, "certificate")} · via ${via}${sorted.length > shown.length ? ` · first ${shown.length} shown` : ""}`,
      facts: [["first cert", fmtDate(first)], ["issuers", topIss]],
      list: shown,
    });
  },
};

// --- Wayback Machine ---------------------------------------------------
const WAYBACK = {
  id: "wayback", name: "Wayback Machine", host: "web.archive.org", kind: "infra",
  async run(d, sig) {
    const ep = `https://web.archive.org/cdx/search/cdx?url=${enc(d + "/*")}&output=json&limit=10&fl=timestamp,original,statuscode&collapse=urlkey`;
    const r = await getJSON(ep, { signal: sig, timeout: 12000 });
    if (r.status === 200 && (Array.isArray(r.json) || r.text?.trim() === "")) {
      const rows = (r.json || []).slice(1); // first row is the header
      if (!rows.length) return result(this, "NOT_FOUND", { http: 200, ms: r.ms, endpoint: ep, raw: r.json, confidence: "MEDIUM", summary: "No archived snapshots found." });
      const fmtTs = (ts) => `${ts.slice(0, 4)}-${ts.slice(4, 6)}-${ts.slice(6, 8)}`;
      return result(this, "INFO", {
        http: 200, ms: r.ms, endpoint: ep, raw: r.json, confidence: "HIGH", url: `https://web.archive.org/web/*/${d}/*`,
        summary: `Archived URLs found (first ${rows.length} unique paths shown).`,
        list: rows.map(([ts, url, sc]) => `${fmtTs(ts)}  ${sc || "-"}  ${url}`),
      });
    }
    return failure(this, r, ep);
  },
};

// --- RDAP ---------------------------------------------------------------
function vcardField(entity, field) {
  const v = entity?.vcardArray?.[1]?.find((x) => x[0] === field);
  return v ? (Array.isArray(v[3]) ? v[3].filter(Boolean).join(" ") : v[3]) : null;
}
const event = (j, action) => j.events?.find((e) => e.eventAction === action)?.eventDate;
const entitiesByRole = (j, role) => {
  const out = [];
  const walk = (ents) => (ents || []).forEach((e) => { if (e.roles?.includes(role)) out.push(e); walk(e.entities); });
  walk(j.entities);
  return out;
};

const RDAP_DOMAIN = {
  id: "rdap-domain", name: "RDAP registration", host: "rdap.org", kind: "infra",
  async run(d, sig) {
    // RDAP knows registrable domains only: walk up from a subdomain until a record is found
    const labels = d.split(".");
    let r, ep;
    for (let i = 0; i <= Math.min(2, labels.length - 2); i++) {
      const cand = labels.slice(i).join(".");
      ep = `https://rdap.org/domain/${enc(cand)}`;
      r = await getJSON(ep, { signal: sig });
      if (r.status !== 404) break;
    }
    const j = r.json;
    if (r.status === 200 && j?.ldhName) {
      const registrar = entitiesByRole(j, "registrar")[0];
      const registrant = entitiesByRole(j, "registrant")[0];
      const abuse = entitiesByRole(j, "abuse")[0];
      const regOrg = vcardField(registrant, "org") || vcardField(registrant, "fn");
      return result(this, "INFO", {
        http: 200, ms: r.ms, endpoint: r.finalUrl || ep, raw: j, confidence: "HIGH",
        summary: `${j.ldhName.toLowerCase()} registered via ${vcardField(registrar, "fn") || "unknown registrar"}`,
        facts: [["registered", fmtDate(event(j, "registration"))], ["expires", fmtDate(event(j, "expiration"))], ["updated", fmtDate(event(j, "last changed"))],
          ["registrant", regOrg && !/redacted|privacy|withheld/i.test(regOrg) ? regOrg : regOrg ? "redacted" : null],
          ["DNSSEC", j.secureDNS ? (j.secureDNS.delegationSigned ? "signed" : "unsigned") : null], ["abuse", vcardField(abuse, "email")]],
        list: [...(j.nameservers || []).map((n) => `NS  ${n.ldhName?.toLowerCase()}`), ...(j.status || []).map((s) => `status  ${s}`)],
      });
    }
    if (r.status === 404)
      return result(this, "NOT_FOUND", { http: 404, ms: r.ms, endpoint: ep, raw: j, confidence: "MEDIUM",
        summary: "No RDAP record. The domain may be unregistered, or its TLD may not offer RDAP (some country-code TLDs don't)." });
    return failure(this, r, ep);
  },
};

const RDAP_IP = {
  id: "rdap-ip", name: "RDAP network", host: "rdap.org", kind: "infra",
  async run(ip, sig) {
    const ep = `https://rdap.org/ip/${enc(ip)}`;
    const r = await getJSON(ep, { signal: sig });
    const j = r.json;
    if (r.status === 200 && j && (j.handle || j.startAddress)) {
      const orgs = [...new Set([...entitiesByRole(j, "registrant"), ...entitiesByRole(j, "administrative")].map((e) => vcardField(e, "org") || vcardField(e, "fn")).filter(Boolean))];
      const abuse = entitiesByRole(j, "abuse").map((e) => vcardField(e, "email")).find(Boolean);
      const cidrs = (j.cidr0_cidrs || []).map((c) => `${c.v4prefix || c.v6prefix}/${c.length}`);
      return result(this, "INFO", {
        http: 200, ms: r.ms, endpoint: r.finalUrl || ep, raw: j, confidence: "HIGH",
        summary: `${j.name || j.handle}${orgs.length ? " · " + orgs.join(", ") : ""}`,
        facts: [["range", j.startAddress && `${j.startAddress} – ${j.endAddress}`], ["CIDR", cidrs.join(", ")], ["country", j.country], ["type", j.type],
          ["registry", (r.finalUrl || "").match(/rdap\.(\w+)\./)?.[1]?.toUpperCase() || j.port43], ["registered", fmtDate(event(j, "registration"))], ["abuse", abuse]],
      });
    }
    if (r.status === 404) return result(this, "NOT_FOUND", { http: 404, ms: r.ms, endpoint: ep, raw: j, confidence: "MEDIUM", summary: "No RDAP record for this address (private, reserved or unallocated range?)." });
    return failure(this, r, ep);
  },
};

function expandIPv6(ip) {
  const [head, tail] = ip.split("::");
  const h = head ? head.split(":") : [];
  const t = tail !== undefined && tail !== "" ? tail.split(":") : [];
  const last = tail !== undefined ? t : h;
  if (last.length && last[last.length - 1].includes(".")) {
    const q = last.pop().split(".").map(Number);
    last.push(((q[0] << 8) | q[1]).toString(16), ((q[2] << 8) | q[3]).toString(16));
  }
  const fill = tail !== undefined ? Array(8 - h.length - t.length).fill("0") : [];
  return [...h, ...fill, ...t].map((x) => x.padStart(4, "0")).join("");
}
const reverseName = (t) =>
  t.version === 4 ? t.value.split(".").reverse().join(".") + ".in-addr.arpa" : expandIPv6(t.value).split("").reverse().join(".") + ".ip6.arpa";

const PTR = { ...dnsModule("PTR", "PTR (reverse)"), id: "dns-ptr" };

// ======================================================================
// MODULE C: pivots & dorks (never fetched)
// ======================================================================
const ENGINES = [
  ["Google", (q) => `https://www.google.com/search?q=${enc(q)}`],
  ["Bing", (q) => `https://www.bing.com/search?q=${enc(q)}`],
  ["DuckDuckGo", (q) => `https://duckduckgo.com/?q=${enc(q)}`],
  ["Yandex", (q) => `https://yandex.com/search/?text=${enc(q)}`],
];

function pivotRow(id, name, summary, { links, dorks } = {}) {
  return result({ id, name, host: "manual pivot", kind: "pivot" }, "PIVOT", { summary, links, dorks, confidence: "NA", ms: null });
}

function pivots(t) {
  const rows = [];
  const note = "Not checked automatically. These sites block browser lookups, so open each link and look for yourself.";
  if (t.type === "username" || (t.type === "email" && t.withLocal)) {
    const u = t.type === "username" ? t.value : t.localUser;
    const tg = /^[A-Za-z][A-Za-z0-9_]{4,31}$/.test(u);
    rows.push(pivotRow("pivot-social", "Social profiles", note, {
      links: [
        ["Instagram", `https://www.instagram.com/${enc(u)}/`], ["X / Twitter", `https://x.com/${enc(u)}`], ["TikTok", `https://www.tiktok.com/@${enc(u)}`],
        ["Threads", `https://www.threads.net/@${enc(u)}`], ["Facebook", `https://www.facebook.com/${enc(u)}`], ["YouTube", `https://www.youtube.com/@${enc(u)}`],
        tg ? ["Telegram", `https://t.me/${enc(u)}`] : null, ["Twitch", `https://www.twitch.tv/${enc(u)}`], ["Medium", `https://medium.com/@${enc(u)}`],
        ["Steam", `https://steamcommunity.com/id/${enc(u)}`], ["LinkedIn search", `https://www.linkedin.com/search/results/people/?keywords=${enc(u)}`],
      ].filter(Boolean),
    }));
    rows.push(pivotRow("dork-user", "Search dorks · username", "Copy a query or open it in a search engine.", {
      dorks: [
        `"${u}"`,
        `"${u}" (site:instagram.com OR site:x.com OR site:tiktok.com OR site:facebook.com)`,
        `site:linkedin.com/in "${u}"`,
        `"${u}" (site:pastebin.com OR site:gist.github.com)`,
        `"@${u}" -site:x.com`,
        `"${u}" (resume OR CV) filetype:pdf`,
      ],
    }));
  }
  if (t.type === "email") {
    rows.push(pivotRow("pivot-email", "Breach & email lookups", "Not checked automatically. These services need you to search on their own site.", {
      links: [
        ["Have I Been Pwned", "https://haveibeenpwned.com/"], ["Mozilla Monitor", "https://monitor.mozilla.org/"],
        ["Hunter email verifier", "https://hunter.io/email-verifier"], ["Hunter domain search", `https://hunter.io/search/${enc(t.domain)}`],
        ["LinkedIn search", `https://www.linkedin.com/search/results/all/?keywords=${enc(t.value)}`],
      ],
    }));
    rows.push(pivotRow("dork-email", "Search dorks · email", "Copy a query or open it in a search engine.", {
      dorks: [
        `"${t.value}"`,
        `"${t.value}" (filetype:pdf OR filetype:xlsx OR filetype:docx OR filetype:csv)`,
        `"${t.value}" (site:pastebin.com OR site:github.com)`,
        `"${t.local}" "${t.domain}"`,
        `"${t.local}" site:linkedin.com`,
      ],
    }));
  }
  if (t.type === "domain") {
    const d = t.value;
    rows.push(pivotRow("pivot-domain", "Recon services", "Not checked automatically. Some of these need a free account.", {
      links: [
        ["Shodan", `https://www.shodan.io/search?query=${enc("hostname:" + d)}`], ["Censys", `https://search.censys.io/search?resource=hosts&q=${enc(d)}`],
        ["VirusTotal", `https://www.virustotal.com/gui/domain/${enc(d)}`], ["urlscan.io", `https://urlscan.io/search/#${enc("domain:" + d)}`],
        ["SecurityTrails", `https://securitytrails.com/domain/${enc(d)}/dns`], ["DNSDumpster", "https://dnsdumpster.com/"],
        ["Hunter (emails)", `https://hunter.io/search/${enc(d)}`], ["BuiltWith", `https://builtwith.com/${enc(d)}`],
      ],
    }));
    rows.push(pivotRow("dork-domain", "Search dorks · domain", "Copy a query or open it in a search engine.", {
      dorks: [
        `site:${d} -site:www.${d}`,
        `site:${d} (filetype:pdf OR filetype:docx OR filetype:xlsx OR filetype:pptx)`,
        `"@${d}" -site:${d}`,
        `site:github.com "${d}"`,
        `site:linkedin.com "${d}"`,
      ],
    }));
  }
  if (t.type === "ip") {
    const ip = t.value;
    rows.push(pivotRow("pivot-ip", "Reputation & scan data", "Not checked automatically.", {
      links: [
        ["Shodan", `https://www.shodan.io/host/${enc(ip)}`], ["Censys", `https://search.censys.io/hosts/${enc(ip)}`],
        ["AbuseIPDB", `https://www.abuseipdb.com/check/${enc(ip)}`], ["VirusTotal", `https://www.virustotal.com/gui/ip-address/${enc(ip)}`],
        ["GreyNoise", `https://viz.greynoise.io/ip/${enc(ip)}`], ["ipinfo", `https://ipinfo.io/${enc(ip)}`],
      ],
    }));
    rows.push(pivotRow("dork-ip", "Search dorks · IP", "Copy a query or open it in a search engine.", {
      dorks: [`"${ip}"`, `"${ip}" (site:pastebin.com OR site:github.com)`],
    }));
  }
  return rows;
}

// ======================================================================
// planning: which checks run for a target
// ======================================================================
function plan(t) {
  const jobs = []; // { mod, arg }
  const user = (u, suffix = "") => USER_MODULES.forEach((m) => jobs.push({ mod: m, arg: u, label: suffix }));
  const dns = (d, types) => types.forEach(([ty, label, fn]) => jobs.push({ mod: dnsModule(ty, label, fn), arg: d }));
  const ALL_DNS = [["A", "A"], ["AAAA", "AAAA"], ["MX", "MX"], ["NS", "NS"], ["TXT", "TXT"], ["TXT", "DMARC", (d) => `_dmarc.${d}`]];

  if (t.type === "username") user(t.value);
  if (t.type === "email") {
    jobs.push({ mod: GRAVATAR, arg: t }, { mod: GH_COMMITS, arg: t }, { mod: GH_USER_EMAIL, arg: t }, { mod: OPENPGP, arg: t });
    dns(t.domain, [["MX", "MX"], ["TXT", "TXT"], ["TXT", "DMARC", (d) => `_dmarc.${d}`]]);
    if (t.withLocal) user(t.localUser, ` (@${t.localUser})`);
  }
  if (t.type === "domain") {
    dns(t.value, ALL_DNS);
    jobs.push({ mod: CRTSH, arg: t.value }, { mod: WAYBACK, arg: t.value }, { mod: RDAP_DOMAIN, arg: t.value });
  }
  if (t.type === "ip") {
    jobs.push({ mod: RDAP_IP, arg: t.value }, { mod: PTR, arg: reverseName(t) });
  }
  // unique row ids when the same module runs twice
  jobs.forEach((j, i) => (j.key = `${j.mod.id}-${i}`));
  return jobs;
}

// ======================================================================
// UI state & rendering
// ======================================================================
const state = { target: null, results: new Map(), jobs: new Map(), filter: "all", runId: 0, ctrl: null, startedAt: null, total: 0, done: 0, busy: false };

const FILTERS = {
  all: () => true,
  found: (r) => r.status === "FOUND",
  notfound: (r) => r.status === "NOT_FOUND",
  problem: (r) => ["RATE_LIMITED", "TIMEOUT", "ERROR"].includes(r.status),
  infra: (r) => r.kind === "infra",
  pivot: (r) => r.kind === "pivot",
};

const STATUS_LABEL = { FOUND: "FOUND", NOT_FOUND: "NOT FOUND", RATE_LIMITED: "RATE LIMITED", TIMEOUT: "TIMEOUT", ERROR: "ERROR", INFO: "INFO", PIVOT: "PIVOT / DORK", RUNNING: "CHECKING" };

function renderTargetCard(t) {
  const card = $("#target-card");
  card.replaceChildren();
  const cell = (k, v, big) => v && card.append(h("div", {}, h("span", { class: "k" }, k), h("span", { class: `v${big ? " big" : ""}` }, v)));
  cell("target", t.value, true);
  cell("type", t.type === "ip" ? `IPv${t.version}` : t.type);
  if (t.type === "email") {
    cell("local part", t.local);
    cell("domain", t.domain);
    cell("md5", t.md5);
    cell("sha-256", t.sha256);
  }
  if (t.type === "ip") cell("reverse name", reverseName(t));
  if (t.note) cell("note", t.note);
  cell("started", new Date(state.startedAt).toLocaleString());
}

function badge(status) {
  return h("span", { class: `badge s-${status}` }, STATUS_LABEL[status] || status);
}

function renderRow(r, isNew) {
  const finding = h("div", { class: "finding" });
  if (r.avatar && r.status === "FOUND") finding.append(h("img", { class: "avatar", src: r.avatar, alt: "", loading: "lazy", referrerpolicy: "no-referrer" }));
  const sum = h("div", { class: "sum" }, r.summary || "");
  if (r.url && r.status !== "PIVOT") sum.append(r.summary ? " " : "", ext(r.url, r.status === "FOUND" ? "↗ profile" : "↗ open"));
  finding.append(sum);
  if (r.facts?.length) finding.append(h("ul", {}, r.facts.map(([k, v]) => h("li", {}, `${k}: `, h("b", {}, String(v))))));
  if (r.links?.length) finding.append(h("ul", {}, r.links.map(([label, href]) => h("li", {}, ext(href, label)))));
  if (r.list?.length) finding.append(h("div", { class: "list" }, r.list.join("\n")));
  if (r.dorks?.length) {
    finding.append(h("div", { class: "dorks" }, r.dorks.map((q) => h("div", { class: "dork" },
      h("code", {}, q),
      h("span", { class: "dork-links" },
        ...ENGINES.map(([name, fn]) => h("a", { href: fn(q), target: "_blank", rel: "noopener noreferrer" }, name)),
        h("button", { type: "button", onclick: () => copyText(q, "Query copied") }, "Copy"))))));
  }

  const actions = h("div", { class: "actions" });
  if (r.url && r.status !== "PIVOT") actions.append(h("a", { class: "icon-btn", href: r.url, target: "_blank", rel: "noopener noreferrer", title: "Open source" }, "open"));
  if (r.raw !== null && r.status !== "RUNNING") actions.append(h("button", { type: "button", class: "icon-btn", title: "Inspect raw JSON", onclick: () => openDrawer(r) }, "{ }"));

  const metric = r.status === "PIVOT" ? "—" : r.status === "RUNNING" ? "…" : `${r.http ?? "—"} · ${r.ms != null ? r.ms + "ms" : "—"}`;
  const row = h("div", { class: `row${isNew ? " enter" : ""}`, role: "row", dataset: { key: r.key, status: r.status } },
    h("span", { class: "c-status", role: "cell" }, badge(r.status)),
    h("span", { class: "src", role: "cell" }, r.source, h("small", {}, r.host || "")),
    finding,
    h("span", { class: "c-conf", role: "cell" }, h("span", { class: `conf c-${r.confidence}`, title: "Confidence in this status" }, r.confidence === "NA" ? "N/A" : r.confidence)),
    h("span", { class: "metric", role: "cell" }, metric),
    actions,
  );
  finding.setAttribute("role", "cell");
  actions.setAttribute("role", "cell");
  row.hidden = !FILTERS[state.filter](r);
  return row;
}

function upsert(key, r, isNew = false) {
  r.key = key;
  state.results.set(key, r);
  const row = renderRow(r, isNew);
  const old = $(`#rows [data-key="${CSS.escape(key)}"]`);
  old ? old.replaceWith(row) : $("#rows").append(row);
}

function refreshCounts() {
  const all = [...state.results.values()];
  for (const btn of $$(".filter")) {
    const n = all.filter(FILTERS[btn.dataset.filter]).length;
    btn.querySelector("b").textContent = n;
  }
  const visible = $$("#rows .row").filter((r) => !r.hidden).length;
  $("#empty").hidden = visible > 0;

  const pct = state.total ? Math.round((state.done / state.total) * 100) : 100;
  $("#progress-bar").style.width = `${pct}%`;
  $(".progress").setAttribute("aria-valuenow", pct);
  $(".progress").classList.toggle("done", state.done === state.total);
  const found = all.filter((r) => r.status === "FOUND").length;
  const probs = all.filter(FILTERS.problem).length;
  const secs = ((performance.now() - state.t0) / 1000).toFixed(1);
  $("#progress-label").textContent = state.done === state.total
    ? `Done · ${state.total} live checks in ${secs}s`
    : `${state.done} / ${state.total} live checks`;
  $("#progress-stats").textContent = `${found} found · ${probs} errors/limits`;
}

function applyFilter(f) {
  state.filter = f;
  for (const btn of $$(".filter")) {
    const on = btn.dataset.filter === f;
    btn.classList.toggle("active", on);
    btn.setAttribute("aria-selected", on);
  }
  for (const row of $$("#rows .row")) row.hidden = !FILTERS[f](state.results.get(row.dataset.key));
  refreshCounts();
}

// ======================================================================
// run
// ======================================================================
async function runScan(raw, forced) {
  const parsed = classify(raw, forced);
  const msg = $("#input-msg");
  if (parsed.error) {
    msg.textContent = parsed.error;
    msg.hidden = false;
    $("#target").focus();
    return;
  }
  msg.hidden = true;

  // cancel a scan still in flight
  state.ctrl?.abort();
  const ctrl = new AbortController();
  const runId = ++state.runId;
  Object.assign(state, { ctrl, results: new Map(), startedAt: Date.now(), t0: performance.now(), done: 0 });

  const t = { ...parsed };
  if (t.type === "email") {
    // "name+tag@x" → "name"; skip if what's left isn't a valid handle
    t.localUser = t.local.split("+")[0];
    t.withLocal = $("#opt-local").checked && RE.username.test(t.localUser);
  }
  if (t.type === "email") {
    t.md5 = md5(t.value);
    t.sha256 = await sha256Hex(t.value);
  }
  state.target = t;

  $("#results").hidden = false;
  $("#rows").replaceChildren();
  renderTargetCard(t);
  $("#btn-json").disabled = true;
  $("#btn-print").disabled = true;
  $("#run").disabled = true;
  $("#run").textContent = "Scanning…";

  const jobs = plan(t);
  state.total = jobs.length;
  for (const j of jobs) {
    const pending = result(j.mod, "RUNNING", { summary: "Checking…", confidence: "NA" });
    pending.raw = null;
    if (j.label) pending.source += j.label;
    upsert(j.key, pending, true);
  }
  for (const p of pivots(t)) upsert(p.id, p, true);
  refreshCounts();
  $("#results").scrollIntoView({ behavior: "smooth", block: "start" });

  state.jobs = new Map(jobs.map((j) => [j.key, j]));
  await execute(jobs, runId);
}

async function execute(jobs, runId) {
  state.busy = true;
  $("#btn-retry").hidden = true;
  await Promise.allSettled(jobs.map(async (j) => {
    let r;
    try {
      r = await j.mod.run(j.arg, state.ctrl.signal);
    } catch (e) {
      r = result(j.mod, "ERROR", { summary: `Check crashed: ${e?.message || e}`, raw: String(e?.stack || e) });
    }
    if (runId !== state.runId) return; // a newer scan replaced this one
    if (j.label) r.source += j.label;
    state.done++;
    upsert(j.key, r);
    refreshCounts();
  }));
  if (runId !== state.runId) return;
  state.busy = false;
  $("#run").disabled = false;
  $("#run").textContent = "Run scan";
  $("#btn-json").disabled = false;
  $("#btn-print").disabled = false;
  updateRetryButton();
  refreshCounts();
}

function failedKeys() {
  return [...state.results.values()].filter((r) => FILTERS.problem(r) && state.jobs.has(r.key)).map((r) => r.key);
}
function updateRetryButton() {
  const n = failedKeys().length;
  const btn = $("#btn-retry");
  btn.hidden = !n || state.busy;
  btn.textContent = `Retry failed (${n})`;
}

/** Re-run only the checks that were rate-limited, timed out or errored. */
async function retryFailed() {
  const keys = failedKeys();
  if (!keys.length || state.busy) return;
  const jobs = keys.map((k) => state.jobs.get(k));
  state.done -= jobs.length;
  state.t0 = performance.now();
  for (const j of jobs) {
    const pending = result(j.mod, "RUNNING", { summary: "Retrying…", confidence: "NA" });
    pending.raw = null;
    if (j.label) pending.source += j.label;
    upsert(j.key, pending);
  }
  $("#run").disabled = true;
  refreshCounts();
  await execute(jobs, state.runId);
}

// ======================================================================
// exports, drawer, clipboard
// ======================================================================
function exportJSON() {
  const t = state.target;
  const results = [...state.results.values()].map(({ key, ...r }) => r);
  const count = (s) => results.filter((r) => r.status === s).length;
  const data = {
    tool: "FAHNDER", version: VERSION, generated_at: new Date().toISOString(), started_at: new Date(state.startedAt).toISOString(),
    target: { type: t.type, value: t.value, ...(t.type === "email" ? { local: t.local, domain: t.domain, md5: t.md5, sha256: t.sha256 } : {}), note: t.note || null },
    summary: { checks: state.total, found: count("FOUND"), not_found: count("NOT_FOUND"), rate_limited: count("RATE_LIMITED"), timeout: count("TIMEOUT"), error: count("ERROR"), info: count("INFO"), pivots: count("PIVOT") },
    results,
  };
  const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
  const a = h("a", {});
  a.href = URL.createObjectURL(blob);
  const stamp = new Date().toISOString().replace(/[:T]/g, "-").slice(0, 16);
  a.download = `fahnder_${t.value.replace(/[^\w.@-]+/g, "_")}_${stamp}.json`;
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 2000);
}

function printDossier() {
  const t = state.target;
  const all = [...state.results.values()];
  const c = (s) => all.filter((r) => r.status === s).length;
  const view = $(".filter.active").textContent.replace(/\d+$/, "").trim();
  $("#print-head").replaceChildren(
    h("h1", {}, "FAHNDER · DOSSIER"),
    h("p", {}, `Target: ${t.value} (${t.type})`),
    h("p", {}, `Generated: ${new Date().toLocaleString()} · View: ${view}`),
    h("p", {}, `${c("FOUND")} found · ${c("NOT_FOUND")} not found · ${c("RATE_LIMITED") + c("TIMEOUT") + c("ERROR")} errors/limits · ${c("INFO")} infra records · ${c("PIVOT")} pivots`),
    h("p", {}, "Account matches show that a profile exists, not that it belongs to the same person. Verify before relying on any finding."),
  );
  window.print();
}

let lastFocus = null;
function openDrawer(r) {
  lastFocus = document.activeElement;
  $("#drawer-title").textContent = `${r.source} · ${r.endpoint || "raw.json"}`;
  $("#drawer-body").textContent = JSON.stringify({ source: r.source, status: r.status, http: r.http, latency_ms: r.ms, endpoint: r.endpoint, data: r.raw }, null, 2);
  $("#drawer").classList.add("open");
  $("#drawer").setAttribute("aria-hidden", "false");
  $("#scrim").hidden = false;
  $("#drawer-close").focus();
}
function closeDrawer() {
  $("#drawer").classList.remove("open");
  $("#drawer").setAttribute("aria-hidden", "true");
  $("#scrim").hidden = true;
  lastFocus?.focus();
}

let toastTimer;
function toast(text) {
  const el = $("#toast");
  el.textContent = text;
  el.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => (el.hidden = true), 1600);
}
async function copyText(text, msg = "Copied") {
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    const ta = h("textarea", { readonly: true, class: "sr-only" });
    ta.value = text;
    document.body.append(ta);
    ta.select();
    document.execCommand("copy");
    ta.remove();
  }
  toast(msg);
}

// ======================================================================
// wiring
// ======================================================================
function liveHint() {
  const v = $("#target").value;
  const msg = $("#input-msg");
  if (!v.trim()) { msg.hidden = true; return; }
  const p = classify(v, $("#type").value);
  msg.hidden = !p.error;
  if (p.error) msg.textContent = p.error;
  $("#run").title = p.error ? "" : `Will scan as ${p.type}: ${p.value}`;
}

function init() {
  $("#scan-form").addEventListener("submit", (e) => {
    e.preventDefault();
    runScan($("#target").value, $("#type").value);
  });
  let hintTimer;
  $("#target").addEventListener("input", () => {
    clearTimeout(hintTimer);
    hintTimer = setTimeout(liveHint, 500);
  });
  $("#type").addEventListener("change", liveHint);
  for (const chip of $$("[data-sample]")) {
    chip.addEventListener("click", () => {
      $("#target").value = chip.dataset.sample;
      $("#type").value = "auto";
      runScan(chip.dataset.sample, "auto");
    });
  }
  for (const btn of $$(".filter")) btn.addEventListener("click", () => applyFilter(btn.dataset.filter));
  $("#btn-json").addEventListener("click", exportJSON);
  $("#btn-retry").addEventListener("click", retryFailed);
  // token: tab-only by default, localStorage only if the user opts in
  try {
    const saved = localStorage.getItem(TOKEN_KEY) || sessionStorage.getItem(TOKEN_KEY);
    if (saved) {
      $("#gh-token").value = saved;
      $("#gh-remember").checked = !!localStorage.getItem(TOKEN_KEY);
    }
  } catch { /* storage blocked: token just won't persist */ }
  const saveToken = () => {
    const v = $("#gh-token").value.trim();
    const bad = v && !ghHeaders();
    $("#input-msg").hidden = !bad;
    if (bad) $("#input-msg").textContent = "That doesn't look like a GitHub token (they start with github_pat_ or ghp_). It won't be used.";
    try {
      sessionStorage.removeItem(TOKEN_KEY);
      localStorage.removeItem(TOKEN_KEY);
      if (v && !bad) ($("#gh-remember").checked ? localStorage : sessionStorage).setItem(TOKEN_KEY, v);
    } catch { /* ignore */ }
  };
  $("#gh-token").addEventListener("change", saveToken);
  $("#gh-remember").addEventListener("change", saveToken);
  $("#btn-print").addEventListener("click", printDossier);
  $("#drawer-close").addEventListener("click", closeDrawer);
  $("#scrim").addEventListener("click", closeDrawer);
  $("#drawer-copy").addEventListener("click", () => copyText($("#drawer-body").textContent, "JSON copied"));
  document.addEventListener("keydown", (e) => { if (e.key === "Escape" && $("#drawer").classList.contains("open")) closeDrawer(); });
  for (const b of $$("[data-copy]")) b.addEventListener("click", () => copyText(b.nextElementSibling.textContent.trim(), "Commands copied"));

  // deep link: index.html#q=torvalds  (fragment, so the target never reaches the web server)
  const m = location.hash.match(/^#q=([^&]+)(?:&type=(\w+))?/);
  if (m) {
    const q = decodeURIComponent(m[1]);
    $("#target").value = q;
    if (m[2] && $(`#type option[value="${m[2]}"]`)) $("#type").value = m[2];
    runScan(q, $("#type").value);
  }
}

// expose pure helpers for tests
export { classify, md5, sha256Hex, expandIPv6, reverseName, describeDNS, unquoteTXT };

if (typeof document !== "undefined") {
  if (document.readyState !== "loading") init();
  else document.addEventListener("DOMContentLoaded", init);
}
