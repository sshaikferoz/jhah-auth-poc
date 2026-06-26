import http from "node:http";
import crypto from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const __dirname = dirname(fileURLToPath(import.meta.url));

// ---------------------------------------------------------------------------
// Configuration (PoC only — in real life pull from env / secret store)
// ---------------------------------------------------------------------------
const CONFIG = {
  baseUrl: "https://id-dev.authentication.sa31.hana.ondemand.com",
  authorizePath: "/oauth/authorize",
  tokenPath: "/oauth/token",
  // OIDC UserInfo endpoint — returns user claims (incl. phone_number) for a
  // given access token. IAS exposes this at /oauth2/userinfo.
  userInfoPath: "/oauth2/userinfo",
  // Scopes requested at authorize time. Per the IAS docs the supported values
  // are exactly: openid, email, profile, groups, offline_access (space-delimited).
  // offline_access yields a refresh_token; the rest release their OIDC claims.
  scope: "openid email profile groups offline_access",
  // Claim name(s) that may carry the phone value, checked in order. The AD
  // attribute is `homePhone` (= "Personal Mobile"); `phone` is the earlier
  // custom IAS attribute; `phone_number` is the standard OIDC claim.
  phoneClaimNames: ["homePhone", "phone", "phone_number"],
  clientId: "sb-jhah-id-card-management!t14943",
  clientSecret:
    "09587024-d25a-4e41-bfec-c8b9b61268b3$4hUB884Vik9tjbTnJ5qOobVwwsAWcN830VOtybdGoQc=",
  // Must match a registered redirect-uri pattern on the OAuth client.
  // The client allows "http://*.localhost:4000/**", which requires BOTH a
  // subdomain (the *) and a path (/**) — so plain http://localhost:4000 is rejected.
  // Chrome resolves *.localhost to 127.0.0.1, so this still hits this server.
  redirectUri: "http://app.localhost:4000/callback",
  // Hardcoded OTP for the PoC.
  otp: "123456",
  port: process.env.PORT || 4000,
};

// Full URL the browser is sent to in step 1 (SAP login → ?code=... on dummy.com).
function authorizeUrl() {
  const u = new URL(CONFIG.baseUrl + CONFIG.authorizePath);
  u.searchParams.set("response_type", "code");
  u.searchParams.set("client_id", CONFIG.clientId);
  u.searchParams.set("redirect_uri", CONFIG.redirectUri);
  u.searchParams.set("scope", CONFIG.scope);
  return u.toString();
}

// ---------------------------------------------------------------------------
// In-memory session store (no DB). Maps sessionId -> session object.
// ---------------------------------------------------------------------------
const sessions = new Map();

function getSession(req, res) {
  const cookies = parseCookies(req);
  let sid = cookies.sid;
  if (!sid || !sessions.has(sid)) {
    sid = crypto.randomUUID();
    sessions.set(sid, { id: sid, createdAt: Date.now() });
    res.setHeader(
      "Set-Cookie",
      `sid=${sid}; HttpOnly; SameSite=Lax; Path=/; Max-Age=3600`,
    );
  }
  return sessions.get(sid);
}

function parseCookies(req) {
  const header = req.headers.cookie || "";
  return Object.fromEntries(
    header
      .split(";")
      .map((c) => c.trim())
      .filter(Boolean)
      .map((c) => {
        const idx = c.indexOf("=");
        return [c.slice(0, idx), decodeURIComponent(c.slice(idx + 1))];
      }),
  );
}

function readJsonBody(req) {
  return new Promise((resolve) => {
    let data = "";
    req.on("data", (chunk) => (data += chunk));
    req.on("end", () => {
      try {
        resolve(data ? JSON.parse(data) : {});
      } catch {
        resolve({});
      }
    });
  });
}

function sendJson(res, status, obj) {
  res.writeHead(status, { "Content-Type": "application/json" });
  res.end(JSON.stringify(obj));
}

function sendHtml(res, file, replacements = {}) {
  let html = readFileSync(join(__dirname, "public", file), "utf8");
  for (const [k, v] of Object.entries(replacements)) {
    html = html.replaceAll(`{{${k}}}`, v);
  }
  res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
  res.end(html);
}

// Decode a JWT payload without verifying (display purposes only).
function decodeJwt(token) {
  try {
    const [, payload] = token.split(".");
    return JSON.parse(Buffer.from(payload, "base64url").toString("utf8"));
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------
// OAuth authorization_code token exchange against SAP Identity Authentication.
// ---------------------------------------------------------------------------
async function exchangeAuthCode(code) {
  const basic = Buffer.from(
    `${CONFIG.clientId}:${CONFIG.clientSecret}`,
  ).toString("base64");

  const tokenRes = await fetch(CONFIG.baseUrl + CONFIG.tokenPath, {
    method: "POST",
    headers: {
      Authorization: `Basic ${basic}`,
      "Content-Type": "application/x-www-form-urlencoded",
      Accept: "application/json",
    },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      code,
      redirect_uri: CONFIG.redirectUri,
    }),
  });

  const data = await tokenRes.json().catch(() => ({}));
  return { ok: tokenRes.ok, status: tokenRes.status, data };
}

// ---------------------------------------------------------------------------
// OIDC UserInfo — fetch user claims (incl. phone_number) for an access token.
// Requires the `phone` scope and the phone attribute released to the app in
// the IAS admin console (Applications → your app → Attributes / OIDC claims).
// ---------------------------------------------------------------------------
async function getUserInfo(accessToken) {
  const res = await fetch(CONFIG.baseUrl + CONFIG.userInfoPath, {
    headers: {
      Authorization: `Bearer ${accessToken}`,
      Accept: "application/json",
    },
  });
  const data = await res.json().catch(() => ({}));
  return { ok: res.ok, status: res.status, data };
}

// Pull the phone value out of a claims object.
// Because this is an XSUAA-issued token, a mapped IAS attribute lands under
// `xs.user.attributes.phone` (always an array). We also check top-level claim
// names for the case where the token is a direct IAS OIDC token instead.
// Handles plain strings, arrays, and the OIDC array-of-objects shape.
function extractPhone(claims = {}) {
  const sources = [claims["xs.user.attributes"] || {}, claims];
  for (const src of sources) {
    for (const name of CONFIG.phoneClaimNames) {
      const v = src[name];
      if (!v) continue;
      if (typeof v === "string") return v;
      if (Array.isArray(v)) return v[0]?.value ?? v[0];
      if (typeof v === "object" && v.value) return v.value;
    }
  }
  return undefined;
}

// ---------------------------------------------------------------------------
// Request handler / routing
// ---------------------------------------------------------------------------
const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://${req.headers.host}`);
  const route = `${req.method} ${url.pathname}`;

  try {
    // Step 1: landing page.
    if (route === "GET /") {
      getSession(req, res);
      return sendHtml(res, "index.html", {
        AUTHORIZE_URL: authorizeUrl(),
        BANNER: "",
      });
    }

    // Step 1b: OAuth redirect target (redirect_uri = http://app.localhost:4000/callback).
    // SAP bounces back here with ?code=...; capture it and jump into the auto OTP flow.
    if (route === "GET /callback") {
      const session = getSession(req, res);
      const code = url.searchParams.get("code");
      const oauthErr = url.searchParams.get("error");

      if (oauthErr) {
        return sendHtml(res, "index.html", {
          AUTHORIZE_URL: authorizeUrl(),
          BANNER: `SAP returned an error: ${oauthErr} — ${
            url.searchParams.get("error_description") || ""
          }`,
        });
      }

      if (!code) {
        return sendHtml(res, "index.html", {
          AUTHORIZE_URL: authorizeUrl(),
          BANNER: "No authorization code was returned by SAP.",
        });
      }

      session.authCode = code;
      session.codeCapturedAt = Date.now();
      // Redirect (without the code in the URL) into the self-running OTP step.
      res.writeHead(302, { Location: "/otp?auto=1" });
      return res.end();
    }

    // Step 2: OTP page (only meaningful once a code is captured).
    if (route === "GET /otp") {
      getSession(req, res);
      return sendHtml(res, "otp.html");
    }

    // Step 3: verify OTP, then exchange the captured auth code for a JWT.
    if (route === "POST /api/verify-otp") {
      const session = getSession(req, res);
      const body = await readJsonBody(req);

      if (!session.authCode) {
        return sendJson(res, 400, {
          ok: false,
          error: "No auth code in session. Start from the login step.",
        });
      }
      if (body.otp !== CONFIG.otp) {
        return sendJson(res, 401, {
          ok: false,
          error: "Invalid OTP. Try 123456.",
        });
      }

      const { ok, status, data } = await exchangeAuthCode(session.authCode);
      if (!ok) {
        return sendJson(res, 502, {
          ok: false,
          error: `Token endpoint returned ${status}`,
          details: data,
        });
      }

      // Option A: the IAS "phone" attribute, mapped through XSUAA trust +
      // xs-security.json, arrives in the access token under
      // xs.user.attributes.phone. Check there first, then the id_token.
      const accessClaims = decodeJwt(data.access_token) || {};
      const idClaims = decodeJwt(data.id_token) || {};
      const phoneNumber = extractPhone(accessClaims) ?? extractPhone(idClaims);

      // Also pull the OIDC UserInfo claims so we can see exactly what the
      // requested scopes (email/profile/groups) actually released.
      let userInfo = null;
      if (data.access_token) {
        const ui = await getUserInfo(data.access_token);
        userInfo = ui.ok ? ui.data : { error: `userinfo ${ui.status}`, details: ui.data };
      }

      Object.assign(session, {
        authenticated: true,
        token: data.access_token,
        idToken: data.id_token,
        refreshToken: data.refresh_token,
        tokenType: data.token_type,
        expiresIn: data.expires_in,
        scope: data.scope,
        phoneNumber,
        obtainedAt: Date.now(),
        authCode: undefined, // single-use
      });

      return sendJson(res, 200, {
        ok: true,
        access_token: data.access_token,
        id_token: data.id_token,
        refresh_token: data.refresh_token,
        token_type: data.token_type,
        expires_in: data.expires_in,
        scope: data.scope,
        claims: accessClaims,
        id_claims: idClaims,
        userinfo: userInfo,
        phone_number: phoneNumber,
        xs_user_attributes: accessClaims["xs.user.attributes"] || {},
      });
    }

    // Inspect the current in-memory session (proves no DB is needed).
    if (route === "GET /api/session") {
      const session = getSession(req, res);
      return sendJson(res, 200, {
        hasCode: Boolean(session.authCode),
        authenticated: Boolean(session.authenticated),
        scope: session.scope,
        expiresIn: session.expiresIn,
        claims: session.token ? decodeJwt(session.token) : null,
      });
    }

    if (route === "POST /api/logout") {
      const sid = parseCookies(req).sid;
      if (sid) sessions.delete(sid);
      res.setHeader("Set-Cookie", "sid=; HttpOnly; Path=/; Max-Age=0");
      return sendJson(res, 200, { ok: true });
    }

    res.writeHead(404, { "Content-Type": "text/plain" });
    res.end("Not found");
  } catch (err) {
    sendJson(res, 500, {
      ok: false,
      error: "Server error",
      details: String(err),
    });
  }
});

server.listen(CONFIG.port, () => {
  console.log(`JHAH auth PoC running at http://localhost:${CONFIG.port}`);
});
