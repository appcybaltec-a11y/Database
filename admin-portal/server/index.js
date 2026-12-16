require("dotenv").config();
const express = require("express");
const cors = require("cors");
const path = require("path");

const app = express();
app.use(cors());
app.use(express.json());
app.use((err, req, res, next) => {
  if (err && err.type === "entity.parse.failed") return res.status(400).json({ error: "invalid JSON body" });
  return next(err);
});
app.use(express.static(path.join(__dirname, "public")));

app.use((req, res, next) => {
  console.log("REQ:", req.method, req.path);
  next();
});

// Test route
app.get("/api/test-cassie", (req, res) => {
  console.log("HIT /api/test-cassie");
  res.json({ ok: true });
});

// Independent backends, each with its own per-login auth. Most use a Bearer
// JWT (7d); Django/Flask ones use session cookies + CSRF. No static token or
// secret exists anywhere; signing secrets only sign tokens and are never used
// here. Each upstream logs in server-side with its own admin credentials,
// caches its auth state in memory, and re-logs-in on expiry/401. Nothing
// secret reaches the browser.
const TIMEOUT_MS = 30000;

function expiryFromJwt(jwt, fallbackMs) {
  try {
    const payload = JSON.parse(Buffer.from(jwt.split(".")[1], "base64url").toString("utf8"));
    if (payload.exp) return payload.exp * 1000 - 60000;
  } catch {}
  return Date.now() + fallbackMs;
}
function extractToken(d) {
  if (!d || typeof d !== "object") return null;
  const known = d.token || d.accessToken || d.access_token || d.authToken
    || (d.data && (d.data.token || d.data.accessToken || d.data.access_token || d.data.authToken))
    || null;
  if (known) return known;
  const jwtLike = (v) => typeof v === "string" && /^eyJ[\w-]+\.[\w-]+\.[\w-]+$/.test(v);
  for (const box of [d, d.data, d.user]) {
    if (box && typeof box === "object") {
      const hit = Object.values(box).find(jwtLike);
      if (hit) return hit;
    }
  }
  return null;
}

class Upstream {
  constructor(name, { base, email, password, credNames, allowNoAuth = false, headers = null, session = null }) {
    this.name = name;
    this.base = (base || "").replace(/\/+$/, "");
    this.email = email;
    this.password = password;
    this.credNames = credNames;
    this.allowNoAuth = allowNoAuth;
    this.extraHeaders = headers;
    this.session = session;
    this.cookies = new Map();
    this.token = null;
    this.tokenExp = 0;
    this.loginInFlight = null;
  }
  get configured() { return Boolean(this.base && (this.allowNoAuth || (this.email && this.password))); }
  status() {
    return {
      upstream: this.base,
      configured: this.configured,
      auth: this.session ? "session-cookie" : (this.allowNoAuth ? "api-key/none" : "bearer-jwt"),
      tokenCached: this.session ? this.cookies.size > 0 : Boolean(this.token && Date.now() < this.tokenExp),
    };
  }
  captureCookies(r) {
    try {
      const list = r.headers.getSetCookie ? r.headers.getSetCookie() : (r.headers.get("set-cookie") ? [r.headers.get("set-cookie")] : []);
      for (const c of list) {
        const pair = c.split(";")[0];
        const i = pair.indexOf("=");
        if (i > 0) this.cookies.set(pair.slice(0, i).trim(), pair.slice(i + 1).trim());
      }
    } catch {}
  }
  cookieHeader() {
    return [...this.cookies.entries()].map(([k, v]) => `${k}=${v}`).join("; ");
  }
  async sessionLogin() {
    const s = this.session;
    const req = async (method, p, opts = {}) => {
      const r = await fetch(this.base + p, { method, redirect: "manual", signal: AbortSignal.timeout(TIMEOUT_MS), ...opts });
      this.captureCookies(r);
      return r;
    };
    if (s.preLoginPath) await req("GET", s.preLoginPath).catch(() => null);
    const headers = {};
    const ck = this.cookieHeader();
    if (ck) headers.Cookie = ck;
    let body;
    if (s.format === "json") {
      headers["Content-Type"] = "application/json";
      body = JSON.stringify({ [s.usernameField]: this.email, [s.passwordField]: this.password });
    } else {
      headers["Content-Type"] = "application/x-www-form-urlencoded";
      const params = new URLSearchParams({ [s.usernameField]: this.email, [s.passwordField]: this.password });
      const csrf = this.cookies.get("csrftoken");
      if (csrf) params.set(s.csrfField || "csrfmiddlewaretoken", csrf);
      body = params.toString();
    }
    const r = await req("POST", s.loginPath, { headers, body });
    const okCookie = !s.successCookie || this.cookies.has(s.successCookie);
    const okStatus = r.ok || (s.successStatus || []).includes(r.status);
    if (!okCookie || !okStatus) {
      throw Object.assign(new Error(`${this.name} login failed (${r.status})`), { status: 502 });
    }
    this.token = "session";
    this.tokenExp = Date.now() + 30 * 60 * 1000;
    if (s.postLoginPath) await req("GET", s.postLoginPath).catch(() => null);
    return "session";
  }
  async login() {
    if (!this.configured) {
      const err = new Error(`${this.name} not configured: set ${this.credNames} on the server`);
      err.status = 503;
      throw err;
    }
    if (this.session) return this.sessionLogin();
    const r = await fetch(this.base + "/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: this.email, password: this.password }),
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
    if (!r.ok) throw Object.assign(new Error(`${this.name} login failed (${r.status})`), { status: 502 });
    const t = extractToken(await r.json().catch(() => null));
    if (!t) throw Object.assign(new Error(`${this.name} login returned no token`), { status: 502 });
    this.token = t;
    this.tokenExp = expiryFromJwt(t, 7 * 24 * 60 * 60 * 1000);
    return t;
  }
  async getToken(force = false) {
    if (this.session) {
      if (!force && this.cookies.size > 0) return "session";
      if (force) this.cookies.clear();
      if (!this.loginInFlight) this.loginInFlight = this.login().finally(() => { this.loginInFlight = null; });
      return this.loginInFlight;
    }
    if (this.allowNoAuth && !(this.email && this.password)) return "";
    if (!force && this.token && Date.now() < this.tokenExp) return this.token;
    if (force) this.token = null;
    if (!this.loginInFlight) this.loginInFlight = this.login().finally(() => { this.loginInFlight = null; });
    return this.loginInFlight;
  }
  async call(method, path, body) {
    const extra = typeof this.extraHeaders === "function" ? this.extraHeaders() : (this.extraHeaders || {});
    const doFetch = async (t) => {
      const headers = { ...extra, "Content-Type": "application/json" };
      if (this.session) {
        const ck = this.cookieHeader();
        if (ck) headers.Cookie = ck;
        const csrf = this.cookies.get("csrftoken");
        if (csrf && method !== "GET") headers["X-CSRFToken"] = csrf;
      } else if (t) {
        headers.Authorization = "Bearer " + t;
      }
      const r = await fetch(this.base + path, {
        method,
        headers,
        body: body === undefined ? undefined : JSON.stringify(body),
        signal: AbortSignal.timeout(TIMEOUT_MS),
        redirect: this.session ? "manual" : "follow",
      });
      if (this.session) this.captureCookies(r);
      return r;
    };
    let r = await doFetch(await this.getToken());
    const expired = this.session && (r.status === 302 || r.status === 303) && /login/i.test(r.headers.get("location") || "");
    if (r.status === 401 || expired) r = await doFetch(await this.getToken(true));
    return r;
  }
  async proxy(res, method, path, body) {
    try {
      const r = await this.call(method, path, body);
      const text = await r.text();
      res.status(r.status);
      if (!text) return res.json({});
      try { return res.json(JSON.parse(text)); }
      catch { res.type("text/plain"); return res.send(text); }
    } catch (e) {
      return res.status(e.status || 502).json({ error: e.message || "upstream request failed" });
    }
  }
}

const enc = encodeURIComponent;

// App 2 — Beemie monorepo backend (live on Render). Admin routes require
// auth + active subscription + role=ADMIN, so this account must be an ADMIN
// with an active subscription, else 403.
const beemie2 = new Upstream("Beemie (App 2)", {
  base: process.env.BEEMIE_BASE_URL || "https://beemie-backend.onrender.com/api/v1",
  email: process.env.BEEMIE_ADMIN_EMAIL || "",
  password: process.env.BEEMIE_ADMIN_PASSWORD || "",
  credNames: "BEEMIE_ADMIN_EMAIL / BEEMIE_ADMIN_PASSWORD",
});

// App 1 — Root Beemie app (live at beemie-com.onrender.com; local override
// via BEEMIE1_BASE_URL=http://localhost:5000/api/v1). Its admin routes check
// login only (no role check), and its /portal/* routes proxy to Apprhyno —
// direct Apprhyno access below supersedes that hop. Login returns {accessToken}.
const beemie1 = new Upstream("Beemie (App 1)", {
  base: process.env.BEEMIE1_BASE_URL || "https://beemie-com.onrender.com/api/v1",
  email: process.env.BEEMIE1_ADMIN_EMAIL || "",
  password: process.env.BEEMIE1_ADMIN_PASSWORD || "",
  credNames: "BEEMIE1_ADMIN_EMAIL / BEEMIE1_ADMIN_PASSWORD",
});

// App 3 — Apprhyno (external, live). Password is the Render-generated
// ADMIN_PASSWORD of the apprhyno-com service (local .env value does not work).
const apprhyno = new Upstream("Apprhyno (App 3)", {
  base: process.env.APPRHYNO_BASE_URL || "https://apprhyno-com.onrender.com/api",
  email: process.env.APPRHYNO_ADMIN_EMAIL || "admin@apprhyno.com",
  password: process.env.APPRHYNO_ADMIN_PASSWORD || process.env.ADMIN_PASSWORD || "",
  credNames: "ADMIN_PASSWORD (apprhyno-com Render env)",
});

// Express Ghana (live) — separate app. Login: POST /auth/login {email,password};
// verified routes: GET /health (public), GET /auth/me, GET /admin/stats, GET /admin/users.
const ghana = new Upstream("Express Ghana", {
  base: process.env.GHANA_BASE_URL || "https://express-ghana-api.onrender.com/api",
  email: process.env.GHANA_ADMIN_EMAIL || "",
  password: process.env.GHANA_ADMIN_PASSWORD || "",
  credNames: "GHANA_ADMIN_EMAIL / GHANA_ADMIN_PASSWORD",
});

// Export Ghana (Django, live) — no JWT login; admin endpoints protected by a
// shared X-Admin-Key header (Option A, enforced in api/views.py when
// ADMIN_API_KEY is set on the Django side; portal sends DJANGO_ADMIN_KEY).
const django = new Upstream("Export Ghana (Django)", {
  base: process.env.DJANGO_BASE_URL || "https://export-ghana-151f.onrender.com/api",
  email: "",
  password: "",
  credNames: "optional DJANGO_ADMIN_KEY (X-Admin-Key header)",
  allowNoAuth: true,
  headers: () => (process.env.DJANGO_ADMIN_KEY ? { "X-Admin-Key": process.env.DJANGO_ADMIN_KEY } : {}),
});

// Main Cybaltec website (Django) — scoped read-only JSON API protected by a
// shared X-API-Key header (CYB_MAIN_API_KEY, same value as the Django
// service's env). No session/JWT login; endpoints 401 on a wrong key.
const cybaltec = new Upstream("Cybaltec Main", {
  base: process.env.CYB_BASE_URL || "https://cybaltec-c9yx.onrender.com",
  email: "",
  password: "",
  credNames: "CYB_MAIN_API_KEY (X-API-Key header)",
  allowNoAuth: true,
  headers: () => (process.env.CYB_MAIN_API_KEY ? { "X-API-Key": process.env.CYB_MAIN_API_KEY } : {}),
});

// Cassie (Django/DRF) — TokenAuthentication (Authorization: Token <token>)
// Login: POST /api/accounts/auth/login/ → {"token": "..."}
// Admin-relevant: /api/moderation/* (flags, suspensions, rules), /api/accounts/* (users), /api/notifications/*
class CassieUpstream extends Upstream {
  constructor(...args) {
    super(...args);
  }
  async login() {
    if (!this.configured) {
      const err = new Error(`${this.name} not configured: set ${this.credNames} on the server}`);
      err.status = 503;
      throw err;
    }
    const r = await fetch(this.base + "/api/accounts/auth/login/", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: this.email, password: this.password }),
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
    if (!r.ok) throw Object.assign(new Error(`${this.name} login failed (${r.status})`), { status: 502 });
    const data = await r.json().catch(() => null);
    const t = data?.token;
    if (!t) throw Object.assign(new Error(`${this.name} login returned no token`), { status: 502 });
    this.token = t;
    this.tokenExp = Date.now() + 30 * 24 * 60 * 60 * 1000;
    return t;
  }
  async call(method, path, body) {
    const extra = typeof this.extraHeaders === "function" ? this.extraHeaders() : (this.extraHeaders || {});
    const doFetch = async (t) => {
      const headers = { ...extra, "Content-Type": "application/json" };
      if (t) headers.Authorization = "Token " + t;
      const r = await fetch(this.base + path, {
        method,
        headers,
        body: body === undefined ? undefined : JSON.stringify(body),
        signal: AbortSignal.timeout(TIMEOUT_MS),
      });
      return r;
    };
    let r = await doFetch(await this.getToken());
    if (r.status === 401) r = await doFetch(await this.getToken(true));
    return r;
  }
}

const cassie = new CassieUpstream("Cassie", {
  base: process.env.CASSIE_BASE_URL || "https://cassie-88z4.onrender.com",
  email: process.env.CASSIE_ADMIN_EMAIL || "",
  password: process.env.CASSIE_ADMIN_PASSWORD || "",
  credNames: "CASSIE_ADMIN_EMAIL / CASSIE_ADMIN_PASSWORD",
});

app.get("/api/health", (req, res) => {
  res.json({
    ok: true,
    beemie2: { label: "Beemie App 2 (Render)", ...beemie2.status() },
    beemie1: { label: "Beemie App 1 (beemie-com)", ...beemie1.status() },
    apprhyno: { label: "Apprhyno App 3 (live)", ...apprhyno.status() },
    ghana: { label: "Express Ghana (live)", ...ghana.status() },
    django: { label: "Export Ghana Django (live)", ...django.status() },
    cybaltec: { label: "Cybaltec Main", ...cybaltec.status() },
    cassie: { label: "Cassie", ...cassie.status() },
  });
});

// ---- Beemie App 2 (/api/beemie/*; aliases without prefix kept for compat) ----
app.get("/api/beemie/stats", (req, res) => beemie2.proxy(res, "GET", "/admin/stats"));
app.get("/api/stats", (req, res) => beemie2.proxy(res, "GET", "/admin/stats"));
app.get("/api/beemie/users", (req, res) => beemie2.proxy(res, "GET", "/admin/users"));
app.get("/api/users", (req, res) => beemie2.proxy(res, "GET", "/admin/users"));
app.get("/api/beemie/users/:userId", (req, res) => beemie2.proxy(res, "GET", `/admin/users/${enc(req.params.userId)}`));
app.post("/api/beemie/users/:userId/action", (req, res) => beemie2.proxy(res, "POST", `/admin/users/${enc(req.params.userId)}/action`, req.body || {}));
app.post("/api/beemie/broadcast", (req, res) => beemie2.proxy(res, "POST", "/admin/broadcast", req.body || {}));
app.get("/api/beemie/verifications/pending", (req, res) => beemie2.proxy(res, "GET", "/admin/verifications/pending"));
app.get("/api/beemie/reports/pending", (req, res) => beemie2.proxy(res, "GET", "/admin/reports/pending"));
app.get("/api/beemie/admin-health", (req, res) => beemie2.proxy(res, "GET", "/admin/health"));
app.get("/api/beemie/verification/requests", (req, res) => beemie2.proxy(res, "GET", "/verification/admin/pending"));
app.post("/api/beemie/verification/:requestId/review", (req, res) => beemie2.proxy(res, "POST", `/verification/admin/${enc(req.params.requestId)}/review`, req.body || {}));
app.get("/api/beemie/reports", (req, res) => beemie2.proxy(res, "GET", "/reports/admin"));
app.post("/api/beemie/reports/:reportId/review", (req, res) => beemie2.proxy(res, "POST", `/reports/admin/${enc(req.params.reportId)}/review`, req.body || {}));

// ---- Beemie App 1 local (/api/beemie1/*) ----
app.get("/api/beemie1/stats", (req, res) => beemie1.proxy(res, "GET", "/admin/stats"));
app.get("/api/beemie1/users", (req, res) => {
  const qs = new URLSearchParams(req.query).toString();
  beemie1.proxy(res, "GET", "/admin/users" + (qs ? "?" + qs : ""));
});
app.put("/api/beemie1/users/:id/premium", (req, res) => beemie1.proxy(res, "PUT", `/admin/users/${enc(req.params.id)}/premium`, req.body || {}));
app.put("/api/beemie1/users/:id/deactivate", (req, res) => beemie1.proxy(res, "PUT", `/admin/users/${enc(req.params.id)}/deactivate`, req.body || {}));
app.get("/api/beemie1/reports", (req, res) => beemie1.proxy(res, "GET", "/admin/reports"));
app.put("/api/beemie1/reports/:id/resolve", (req, res) => beemie1.proxy(res, "PUT", `/admin/reports/${enc(req.params.id)}/resolve`, req.body || {}));
app.post("/api/beemie1/reports", (req, res) => beemie1.proxy(res, "POST", "/admin/reports", req.body || {}));
app.get("/api/beemie1/me", (req, res) => beemie1.proxy(res, "GET", "/auth/me"));

// ---- Apprhyno App 3 (/api/apprhyno/*; bare aliases kept for compat) ----
app.get("/api/apprhyno/dashboard", (req, res) => apprhyno.proxy(res, "GET", "/dashboard"));
app.get("/api/dashboard", (req, res) => apprhyno.proxy(res, "GET", "/dashboard"));
app.get("/api/apprhyno/payments", (req, res) => apprhyno.proxy(res, "GET", "/payments"));
app.get("/api/payments", (req, res) => apprhyno.proxy(res, "GET", "/payments"));
app.get("/api/apprhyno/providers", (req, res) => apprhyno.proxy(res, "GET", "/providers"));
app.get("/api/providers", (req, res) => apprhyno.proxy(res, "GET", "/providers"));
app.patch("/api/apprhyno/payments/:reference/approve", (req, res) => apprhyno.proxy(res, "PATCH", `/payments/${enc(req.params.reference)}/approve`, req.body || {}));
app.patch("/api/apprhyno/payments/:reference/reject", (req, res) => apprhyno.proxy(res, "PATCH", `/payments/${enc(req.params.reference)}/reject`, req.body || {}));
app.patch("/api/apprhyno/dashboard/requests/:id/assign", (req, res) => apprhyno.proxy(res, "PATCH", `/dashboard/requests/${enc(req.params.id)}/assign`, req.body || {}));
app.patch("/api/apprhyno/dashboard/requests/:id", (req, res) => apprhyno.proxy(res, "PATCH", `/dashboard/requests/${enc(req.params.id)}`, req.body || {}));
app.patch("/api/apprhyno/dashboard/providers/:id", (req, res) => apprhyno.proxy(res, "PATCH", `/dashboard/providers/${enc(req.params.id)}`, req.body || {}));
app.patch("/api/apprhyno/dashboard/tickets/:id", (req, res) => apprhyno.proxy(res, "PATCH", `/dashboard/tickets/${enc(req.params.id)}`, req.body || {}));

// ---- Express Ghana (/api/ghana/*) ----
app.get("/api/ghana/health", async (req, res) => {
  try {
    const r = await fetch(ghana.base + "/health", { signal: AbortSignal.timeout(TIMEOUT_MS) });
    const text = await r.text();
    res.status(r.status);
    try { return res.json(JSON.parse(text)); } catch { res.type("text/plain"); return res.send(text); }
  } catch (e) {
    return res.status(502).json({ error: "Express Ghana health check failed" });
  }
});
app.get("/api/ghana/stats", (req, res) => ghana.proxy(res, "GET", "/admin/stats"));
app.get("/api/ghana/users", (req, res) => ghana.proxy(res, "GET", "/admin/users"));
app.get("/api/ghana/me", (req, res) => ghana.proxy(res, "GET", "/auth/me"));
// Verified live (authenticated probe): /admin/stats counts, /admin/users,
// /admin/{bookings,flights,jet-bookings,pickups,freights,helicopter-bookings,
// vehicle-bookings}, public /jets and /products. Top-level /bookings is 404.
app.get("/api/ghana/bookings", (req, res) => ghana.proxy(res, "GET", "/admin/bookings"));
app.get("/api/ghana/flights", (req, res) => ghana.proxy(res, "GET", "/admin/flights"));
app.get("/api/ghana/jet-bookings", (req, res) => ghana.proxy(res, "GET", "/admin/jet-bookings"));
app.get("/api/ghana/pickups", (req, res) => ghana.proxy(res, "GET", "/admin/pickups"));
app.get("/api/ghana/freights", (req, res) => ghana.proxy(res, "GET", "/admin/freights"));
app.get("/api/ghana/helicopter-bookings", (req, res) => ghana.proxy(res, "GET", "/admin/helicopter-bookings"));
app.get("/api/ghana/vehicle-bookings", (req, res) => ghana.proxy(res, "GET", "/admin/vehicle-bookings"));
app.get("/api/ghana/jets", (req, res) => ghana.proxy(res, "GET", "/jets"));
app.get("/api/ghana/products", (req, res) => ghana.proxy(res, "GET", "/products"));

// ---- Export Ghana Django (/api/django/*) ----
app.get("/api/django/health", (req, res) => django.proxy(res, "GET", "/health/"));
app.get("/api/django/stats", (req, res) => django.proxy(res, "GET", "/admin/stats/"));
app.get("/api/django/events", (req, res) => {
  const qs = new URLSearchParams(req.query).toString();
  django.proxy(res, "GET", "/admin/events/" + (qs ? "?" + qs : ""));
});
app.get("/api/django/sync", (req, res) => django.proxy(res, "GET", "/admin/sync/"));
app.post("/api/django/sync", (req, res) => django.proxy(res, "POST", "/admin/sync/", req.body || {}));

const qsOf = (req) => { const s = new URLSearchParams(req.query).toString(); return s ? "?" + s : ""; };

// ---- Main Cybaltec website (/api/cybaltec/*, X-API-Key read-only) ----
app.get("/api/cybaltec/summary", (req, res) => cybaltec.proxy(res, "GET", "/api/summary/"));
app.get("/api/cybaltec/bookings", (req, res) => cybaltec.proxy(res, "GET", "/api/bookings/" + qsOf(req)));
app.get("/api/cybaltec/payments", (req, res) => cybaltec.proxy(res, "GET", "/api/payments/" + qsOf(req)));
app.get("/api/cybaltec/invoices", (req, res) => cybaltec.proxy(res, "GET", "/api/invoices/" + qsOf(req)));
app.get("/api/cybaltec/customers", (req, res) => cybaltec.proxy(res, "GET", "/api/customers/" + qsOf(req)));
app.get("/api/cybaltec/inquiries", (req, res) => cybaltec.proxy(res, "GET", "/api/inquiries/" + qsOf(req)));

// ---- Cassie (/api/cassie/*, DRF Token auth) ----
// Moderation: flags, suspensions, rules (verified working)
app.get("/api/cassie/moderation/flags", (req, res) => cassie.proxy(res, "GET", "/api/moderation/flags/" + qsOf(req)));
app.get("/api/cassie/moderation/suspensions", (req, res) => cassie.proxy(res, "GET", "/api/moderation/suspensions/" + qsOf(req)));
app.get("/api/cassie/moderation/rules", (req, res) => cassie.proxy(res, "GET", "/api/moderation/rules/" + qsOf(req)));
// Stats
app.get("/api/cassie/stats", (req, res) => cassie.proxy(res, "GET", "/api/admin/stats/"));
// Admin list views (require corresponding upstream endpoints)
console.log("REGISTERING CASSIE ADMIN ROUTES");
app.get("/api/cassie/accounts/users", (req, res) => {
  console.log("HIT /api/cassie/accounts/users", req.path);
  cassie.proxy(res, "GET", "/api/admin/users/" + qsOf(req));
});
app.get("/api/cassie/social/posts", (req, res) => {
  console.log("HIT /api/cassie/social/posts", req.path);
  cassie.proxy(res, "GET", "/api/admin/posts/" + qsOf(req));
});
app.get("/api/cassie/dating/matches", (req, res) => {
  console.log("HIT /api/cassie/dating/matches", req.path);
  cassie.proxy(res, "GET", "/api/admin/matches/" + qsOf(req));
});
// Other endpoints (notifications, communities, social, discovery) - uncomment if upstream supports them
// app.get("/api/cassie/notifications", (req, res) => cassie.proxy(res, "GET", "/api/notifications/" + qsOf(req)));
// app.get("/api/cassie/communities", (req, res) => cassie.proxy(res, "GET", "/api/communities/" + qsOf(req)));
// app.get("/api/cassie/social/posts", (req, res) => cassie.proxy(res, "GET", "/api/social/posts/" + qsOf(req)));
// app.get("/api/cassie/discovery/suggestions", (req, res) => cassie.proxy(res, "GET", "/api/discovery/suggestions/" + qsOf(req)));

app.use("/api", (req, res) => res.status(404).json({ error: "not found" }));
app.use((req, res) => res.sendFile(path.join(__dirname, "public", "index.html")));

const PORT = process.env.PORT || 5000;
app.listen(PORT, () => console.log(`Admin API on ${PORT} | beemie2:${beemie2.base} beemie1:${beemie1.base} apprhyno:${apprhyno.base} ghana:${ghana.base} django:${django.base} cyb:${cybaltec.base} cassie:${cassie.base}`));
