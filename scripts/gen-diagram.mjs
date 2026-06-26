#!/usr/bin/env node
/**
 * Generate docs/architecture.excalidraw — an Excalidraw scene describing the
 * JHAH auth PoC (server.js): OAuth2 authorization-code flow against SAP IAS
 * with a local OTP gate inserted before the token exchange.
 *
 * Open it at https://excalidraw.com (File > Open) or with the VS Code
 * "Excalidraw" extension. Regenerate: `npm run gen:diagram`.
 */
import { writeFileSync, mkdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const OUT = join(__dirname, "..", "docs", "architecture.excalidraw");

let n = 1;
const nid = (p) => `${p}-${n++}`;
const nonce = () => (n * 1103515245 + 12345) % 2147483647;
const els = [];

const BASE = {
  angle: 0, strokeWidth: 2, strokeStyle: "solid", roughness: 1, opacity: 100,
  groupIds: [], frameId: null, roundness: null, boundElements: [],
  updated: 1, link: null, locked: false, isDeleted: false, version: 1,
};

function rect(id, x, y, w, h, { stroke = "#1e1e1e", bg = "transparent", fill = "solid", round = true, sw = 2 } = {}) {
  els.push({
    ...BASE, id, type: "rectangle", x, y, width: w, height: h,
    strokeColor: stroke, backgroundColor: bg, fillStyle: fill, strokeWidth: sw,
    seed: nonce(), versionNonce: nonce(), roundness: round ? { type: 3 } : null,
  });
}

function text(id, x, y, str, { size = 16, color = "#1e1e1e", align = "left", w, family = 2 } = {}) {
  const lines = str.split("\n");
  const lineHeight = 1.25;
  const width = w ?? Math.max(...lines.map((l) => l.length)) * size * 0.56;
  const height = lines.length * size * lineHeight;
  els.push({
    ...BASE, id, type: "text", x, y, width, height,
    strokeColor: color, backgroundColor: "transparent", fillStyle: "solid",
    seed: nonce(), versionNonce: nonce(), fontSize: size, fontFamily: family,
    text: str, textAlign: align, verticalAlign: "top", containerId: null,
    originalText: str, lineHeight, baseline: Math.round(size * lineHeight) - 4,
  });
}

/** Box with centered multi-line label. */
function node(x, y, w, h, label, opts = {}) {
  const id = nid("rect");
  rect(id, x, y, w, h, opts);
  const size = opts.size ?? 14;
  const lines = label.split("\n");
  const th = lines.length * size * 1.25;
  const tw = Math.max(...lines.map((l) => l.length)) * size * 0.56;
  text(nid("t"), x + (w - tw) / 2, y + (h - th) / 2, label, {
    size, color: opts.textColor ?? "#1e1e1e", align: "center", w: tw,
    family: opts.family ?? 2,
  });
  return { id, x, y, w, h, cx: x + w / 2, cy: y + h / 2 };
}

function arrow(sx, sy, ex, ey, label, { color = "#1971c2", labelDx = 0, labelDy = -8, size = 11, dashed = false } = {}) {
  const id = nid("arrow");
  const el = {
    ...BASE, id, type: "arrow", x: sx, y: sy,
    width: Math.abs(ex - sx), height: Math.abs(ey - sy),
    strokeColor: color, backgroundColor: "transparent", fillStyle: "solid",
    seed: nonce(), versionNonce: nonce(),
    points: [[0, 0], [ex - sx, ey - sy]], lastCommittedPoint: null,
    startBinding: null, endBinding: null, startArrowhead: null,
    endArrowhead: "arrow", elbowed: false,
  };
  if (dashed) el.strokeStyle = "dashed";
  els.push(el);
  if (label) {
    const mx = (sx + ex) / 2 + labelDx;
    const my = (sy + ey) / 2 + labelDy;
    const tw = Math.max(...label.split("\n").map((l) => l.length)) * size * 0.56;
    text(nid("al"), mx - tw / 2, my, label, { size, color, w: tw, family: 2, align: "center" });
  }
}

// ── Title ────────────────────────────────────────────────────────────────────
text(nid("title"), 300, -56, "JHAH ID Card Management — Auth PoC", { size: 26, family: 1 });
text(nid("sub"), 300, -20,
  "OAuth 2.0 Authorization-Code flow vs SAP Identity Authentication · local OTP gate before token exchange · in-memory session, no DB",
  { size: 12, color: "#868e96" });

// ── Browser (left) ─────────────────────────────────────────────────────────
const br = { stroke: "#1e1e1e", bg: "#f1f3f5" };
node(40, 150, 200, 110, "Browser (User)\n\nindex.html → otp.html\n6-digit OTP input", { ...br, size: 13 });

// ── PoC server (center container) ────────────────────────────────────────────
rect(nid("poc"), 300, 60, 470, 600, { stroke: "#1971c2", bg: "#ffffff", sw: 3 });
text(nid("pt"), 320, 72, "JHAH Auth PoC — Node http server  :4000", { size: 15, color: "#1971c2", family: 1, w: 440 });
text(nid("pt2"), 320, 96, "no framework · node:crypto · fetch · serves /public", { size: 11, color: "#868e96", w: 440 });

node(320, 124, 430, 56,
  "In-memory  sessions  Map  (NO database)\nkeyed by httpOnly 'sid' cookie · holds authCode + tokens",
  { bg: "#f8f9fa", stroke: "#adb5bd", size: 11 });

const ep = { bg: "#e7f5ff", stroke: "#1971c2", size: 12 };
const rGet     = node(320, 200, 205, 46, "GET /\nserve login page", { ...ep, size: 11 });
const rCb      = node(545, 200, 205, 46, "GET /callback\ncapture ?code", { ...ep, size: 11 });
const rOtp     = node(320, 262, 205, 46, "GET /otp\nserve OTP page", { ...ep, size: 11 });
const rVerify  = node(545, 262, 205, 60, "POST /api/verify-otp\n★ OTP gate + exchange ★", { bg: "#fff3bf", stroke: "#f08c00", size: 11 });
const rSess    = node(320, 338, 205, 40, "GET /api/session", { ...ep, size: 11 });
const rLogout  = node(545, 338, 205, 40, "POST /api/logout", { ...ep, size: 11 });

node(320, 400, 430, 56,
  "OTP gate: hardcoded PoC code 123456, checked BEFORE\ntoken exchange. Swap for SMS / TOTP in production.",
  { bg: "#fff0f6", stroke: "#e64980", size: 11 });

node(320, 470, 430, 70,
  "On OTP pass:  POST /oauth/token (Basic client creds)\n→ access_token + id_token + refresh_token,\nthen GET /oauth2/userinfo → phone_number + claims",
  { bg: "#f8f9fa", stroke: "#adb5bd", size: 11 });

node(320, 556, 430, 40,
  "redirect_uri = http://app.localhost:4000/callback  (wildcard host+path)",
  { bg: "#f8f9fa", stroke: "#adb5bd", size: 11 });

// ── SAP IAS (right container) ────────────────────────────────────────────────
rect(nid("ias"), 840, 120, 230, 380, { stroke: "#2f9e44", bg: "#ffffff", sw: 3 });
text(nid("it"), 858, 132, "SAP Identity Authentication", { size: 14, color: "#2f9e44", family: 1, w: 210 });
text(nid("it2"), 858, 154, "id-dev.authentication.sa31\n.hana.ondemand.com", { size: 10, color: "#868e96", w: 210 });

const ie = { bg: "#ebfbee", stroke: "#2f9e44", size: 12 };
const iAuth = node(858, 200, 195, 50, "/oauth/authorize\n(login UI)", { ...ie, size: 11 });
const iTok  = node(858, 290, 195, 50, "/oauth/token\n(code → JWT)", { ...ie, size: 11 });
const iInfo = node(858, 380, 195, 50, "/oauth2/userinfo\n(phone_number)", { ...ie, size: 11 });

// ── Flow arrows ──────────────────────────────────────────────────────────────
// Front-channel (browser): blue. Back-channel (server → IAS): orange, dashed.
const BACK = "#e8590c";

arrow(240, 195, 320, 220, "1  GET / (set sid)", { labelDy: -22 });
arrow(240, 175, 858, 215, "2  Sign in → /oauth/authorize  (scope: openid phone)", { labelDy: -20 });
arrow(948, 250, 750, 215, "3  302  ?code=...  →  /callback", { labelDy: -20 });
arrow(640, 246, 470, 270, "4  save code → 302 /otp", { color: "#868e96", labelDy: -16 });
arrow(240, 230, 320, 282, "5  GET /otp", { labelDy: 6 });
arrow(240, 250, 545, 290, "6  POST /api/verify-otp  {otp}", { labelDy: 16 });

arrow(750, 285, 858, 305, "7  exchange code (Basic creds)", { color: BACK, dashed: true, labelDy: -16 });
arrow(858, 320, 750, 300, "8  tokens (access/id/refresh)", { color: BACK, dashed: true, labelDy: 8 });
arrow(750, 312, 858, 400, "9  GET userinfo (Bearer)", { color: BACK, dashed: true, labelDy: -16 });
arrow(858, 410, 750, 318, "10  phone_number + claims", { color: BACK, dashed: true, labelDy: 10 });

arrow(545, 300, 240, 270, "11  JSON: tokens + phone (shown in UI)", { labelDy: -22 });

// ── Legend ──────────────────────────────────────────────────────────────────
const ly = 700;
node(40, ly, 200, 34, "actor / external", { bg: "#f1f3f5", stroke: "#1e1e1e", size: 11 });
node(260, ly, 200, 34, "PoC route", { bg: "#e7f5ff", stroke: "#1971c2", size: 11 });
node(480, ly, 200, 34, "OTP gate", { bg: "#fff3bf", stroke: "#f08c00", size: 11 });
node(700, ly, 200, 34, "SAP IAS endpoint", { bg: "#ebfbee", stroke: "#2f9e44", size: 11 });
text(nid("lg"), 40, ly + 44, "— blue = front-channel (browser)      – – orange = back-channel (server → IAS, client secret)", { size: 11, color: "#868e96" });

const scene = {
  type: "excalidraw", version: 2, source: "https://excalidraw.com",
  elements: els, appState: { gridSize: null, viewBackgroundColor: "#ffffff" }, files: {},
};

mkdirSync(dirname(OUT), { recursive: true });
writeFileSync(OUT, JSON.stringify(scene, null, 2));
console.log(`wrote ${OUT} (${els.length} elements)`);
