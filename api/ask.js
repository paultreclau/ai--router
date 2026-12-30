/* /api/ask — Vercel 서버리스 함수
 *
 * 브라우저에 Gemini API 키를 두지 않고, Vercel 환경변수로만 구글 Gemini를 호출한다.
 *   GEMINI_API_KEY_1 (메인) → 실패·한도 초과 시 GEMINI_API_KEY_2 (백업) 자동 폴백
 *
 * 인증
 *   모든 POST에는 앱 비밀번호 헤더 X-App-Password가 있어야 한다.
 *   기대값은 환경변수 APP_PASSWORD와 SHA-256 다이제스트의 timingSafeEqual로 비교한다.
 *   APP_PASSWORD가 비어 있으면 닫힘(fail closed)으로 503을 돌려준다.
 *
 * 요청 (JSON)
 *   { prompt, model?, temperature?, images? }     ← 프롬프트 + 사진(inlineData) 최대 4장
 *   { systemPrompt, userPrompt, model? }          ← 시스템/사용자 프롬프트를 나눠 보내도 됨
 *   { mode: "lookup", name, target? }             ← 새 AI 추가용 실시간 공식 정보 조회
 * 응답 (JSON)
 *   { text, model, keyIndex }                     ← 성공
 *   { error, attempts }                           ← 모두 실패
 *   { ok: true, role, keywords, guide, emoji, url, appUrl, iconUrl, ... }  ← lookup
 *
 * 키 값은 응답·오류 메시지·로그 어디에도 남기지 않는다.
 */

const dns = require("dns");
const net = require("net");
const crypto = require("crypto");

const GEMINI_ENDPOINT = "https://generativelanguage.googleapis.com/v1beta/models/";
const PRIMARY_MODEL = "gemini-3.5-flash-lite";
const FALLBACK_MODEL = "gemini-3.8-flash";
const ALLOWED_MODELS = new Set([PRIMARY_MODEL, FALLBACK_MODEL]);
const ALLOWED_ORIGIN_HOSTS = new Set([
  "ai-router-ten-gamma.vercel.app",
  "ai-router-paultreclau.vercel.app"
]);
const DEFAULT_TEMPERATURE = 0.3;
const TIMEOUT_MS = 25000;
const MAX_BODY_BYTES = 4 * 1024 * 1024; /* 질문 사진(base64)을 실어 보내도 되도록 넉넉히 */
const MAX_IMAGES = 4; /* 질문 한 번에 붙일 수 있는 사진 수 */
const IMAGE_MIME = /^image\/(jpeg|png|webp|gif|heic|heif)$/i;
const MAX_PROMPT_CHARS = 24000; /* 일반 질문 프롬프트 상한(문자). 하루 쓰기엔 넉넉하고 한 번의 큰 소모는 막는다. */
/* 요청 속도 제한(슬라이딩 창). 서버리스 메모리라 따뜻한 인스턴스마다 best-effort로 센다. */
const RATE_LIMITS = {
  chat: { perIp: 25, perIpWindowMs: 10 * 60 * 1000, global: 120, globalWindowMs: 60 * 60 * 1000 },
  lookup: { perIp: 10, perIpWindowMs: 10 * 60 * 1000, global: 60, globalWindowMs: 60 * 60 * 1000 }
};
const RATE_MAX_KEYS = 5000;

const LOOKUP_UA =
  "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1";
/* 앱스토어 페이지는 아이폰 UA로 요청하면 itms-appss:// 로 301 리다이렉트되므로 데스크톱 UA를 쓴다. */
const DESKTOP_UA =
  "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15";
const EXCLUDE_LINK_HOSTS =
  /(^|\.)(apple\.com|mzstatic\.com|icloud\.com|google\.com|gstatic\.com|facebook\.com|twitter\.com|x\.com|youtube\.com|instagram\.com|linkedin\.com|tiktok\.com|github\.com)$/i;
const KO_LATIN_ALIAS = {
  "네이버": "naver",
  "카카오": "kakao",
  "구글": "google",
  "애플": "apple",
  "메타": "meta",
  "오픈에이아이": "openai",
  "클로드": "claude",
  "제미나이": "gemini",
  "챗지피티": "chatgpt",
  "퍼플렉시티": "perplexity",
  "그록": "grok",
  "뤼튼": "wrtn",
  "클로바": "clova",
  "하이퍼클로바": "hyperclova",
  "미드저니": "midjourney",
  "일레븐랩스": "elevenlabs",
  "코파일럿": "copilot",
  "미스트랄": "mistral",
  "노션": "notion",
  "캐릭터": "character",
  "인프런": "inflearn"
};

function sendJson(res, status, payload) {
  res.statusCode = status;
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.setHeader("Cache-Control", "no-store, max-age=0");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.end(JSON.stringify(payload));
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on("data", (chunk) => {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        reject(new Error("요청 본문이 너무 커요"));
        try { req.destroy(); } catch (e) {}
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      if (!chunks.length) { resolve({}); return; }
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString("utf8")));
      } catch (e) {
        reject(new Error("JSON 형식이 아니에요"));
      }
    });
    req.on("error", reject);
  });
}

function getKeys() {
  const list = [process.env.GEMINI_API_KEY_1, process.env.GEMINI_API_KEY_2]
    .map((value) => String(value || "").trim())
    .filter((value) => value.length > 0);
  return list.filter((value, i) => list.indexOf(value) === i);
}

function safeModel(name) {
  const model = String(name || "").trim().replace(/^models\//, "");
  if (!/^gemini[0-9A-Za-z._-]*$/i.test(model)) return "";
  return model;
}

function getModels(requested) {
  const list = [];
  const wanted = safeModel(requested);
  if (wanted && ALLOWED_MODELS.has(wanted)) list.push(wanted);
  [PRIMARY_MODEL, FALLBACK_MODEL].forEach((model) => {
    if (list.indexOf(model) < 0) list.push(model);
  });
  return list;
}

function buildPrompt(body) {
  const direct = typeof body.prompt === "string" ? body.prompt.trim() : "";
  if (direct) return direct;
  const system = typeof body.systemPrompt === "string" ? body.systemPrompt.trim() : "";
  const user = typeof body.userPrompt === "string" ? body.userPrompt.trim() : "";
  if (system && user) return system + "\n\n요청:\n" + user;
  return system || user;
}

/* 브라우저가 보낸 사진(리사이즈된 JPEG base64)을 검증해 inlineData 파트로 바꿈다. */
function sanitizeImages(value) {
  if (!Array.isArray(value)) return [];
  const out = [];
  for (let i = 0; i < value.length; i++) {
    const raw = value[i];
    if (!raw || typeof raw !== "object") continue;
    const mimeType = String(raw.mimeType || "").trim().toLowerCase();
    if (!IMAGE_MIME.test(mimeType)) continue;
    let data = String(raw.data || "").trim();
    if (data.slice(0, 5).toLowerCase() === "data:") {
      const comma = data.indexOf(",");
      if (comma < 0) continue;
      data = data.slice(comma + 1);
    }
    data = data.replace(/\s+/g, "");
    if (data.length < 32 || !/^[A-Za-z0-9+/=]+$/.test(data)) continue;
    out.push({ mimeType: mimeType, data: data });
    if (out.length >= MAX_IMAGES) break;
  }
  return out;
}

function scrub(text, keys) {
  let out = String(text || "");
  keys.forEach((key) => {
    if (key) out = out.split(key).join("***");
  });
  return out.replace(/AIza[0-9A-Za-z_\-]{10,}/g, "***").slice(0, 300);
}

function firstHeaderHost(value) {
  return String(value || "").split(",")[0].trim().toLowerCase();
}

/* 이 앱의 공식 도메인 2개와, 같은 프로젝트의 Vercel 프리뷰 도메인(ai-router-*.vercel.app)만 허용한다. */
function isAllowedOriginHost(hostname) {
  const name = String(hostname || "").toLowerCase();
  if (!name) return false;
  if (ALLOWED_ORIGIN_HOSTS.has(name)) return true;
  return /^ai-router-[a-z0-9-]+\.vercel\.app$/.test(name);
}

function sameOrigin(req) {
  const origin = req.headers.origin;
  if (!origin) return false; /* Origin 헤더가 없으면 막는다 */
  let parsed;
  try {
    parsed = new URL(origin);
  } catch (e) {
    return false; /* Origin: "null" 등 파싱 실패 */
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") return false;
  const host = firstHeaderHost(req.headers["x-forwarded-host"] || req.headers.host || "");
  if (!host) return false;
  if (parsed.host.toLowerCase() !== host) return false;
  return isAllowedOriginHost(parsed.hostname);
}

/* ═══════════════ 보안 방어: 속도 제한 · Sec-Fetch-Site · 선택 토큰 ═══════════════ */

const rateBuckets = new Map(); /* key -> [timestamp, ...] 오름차순 */

/* 클라이언트 IP. Vercel이 붙여 주는 x-real-ip를 먼저 보고, 없으면 x-forwarded-for 첫 홉, 그다음 소켓 주소. */
function getClientIp(req) {
  const headers = (req && req.headers) || {};
  const real = firstHeaderHost(headers["x-real-ip"]);
  if (real) return real.slice(0, 64);
  const xff = firstHeaderHost(headers["x-forwarded-for"]);
  if (xff) return xff.slice(0, 64);
  const socketIp = req && req.socket && req.socket.remoteAddress ? String(req.socket.remoteAddress).toLowerCase() : "";
  return socketIp.slice(0, 64) || "unknown";
}

function pruneRateBuckets(now, maxWindowMs) {
  for (const [key, list] of rateBuckets) {
    const last = list.length ? list[list.length - 1] : 0;
    if (now - last > maxWindowMs) rateBuckets.delete(key);
  }
}

function recentHits(key, now, windowMs) {
  const list = rateBuckets.get(key) || [];
  const cut = now - windowMs;
  let i = 0;
  while (i < list.length && list[i] <= cut) i++;
  const kept = i ? list.slice(i) : list;
  rateBuckets.set(key, kept);
  return kept;
}

function checkRateLimit(req, kind) {
  const cfg = kind === "lookup" ? RATE_LIMITS.lookup : RATE_LIMITS.chat;
  const now = Date.now();
  if (rateBuckets.size > RATE_MAX_KEYS) pruneRateBuckets(now, 60 * 60 * 1000);
  const ip = getClientIp(req);
  const ipKey = kind + ":ip:" + ip;
  const ipHits = recentHits(ipKey, now, cfg.perIpWindowMs);
  if (ipHits.length >= cfg.perIp) {
    return { allowed: false, retryAfter: Math.max(1, Math.ceil((ipHits[0] + cfg.perIpWindowMs - now) / 1000)), scope: "ip" };
  }
  const globalKey = kind + ":global";
  const globalHits = recentHits(globalKey, now, cfg.globalWindowMs);
  if (globalHits.length >= cfg.global) {
    return { allowed: false, retryAfter: Math.max(1, Math.ceil((globalHits[0] + cfg.globalWindowMs - now) / 1000)), scope: "global" };
  }
  ipHits.push(now);
  globalHits.push(now);
  return { allowed: true };
}

/* 브라우저가 붙이는 Sec-Fetch-Site가 있으면 same-origin·same-site만 허용한다. 헤더가 없는 요청은 계속 sameOrigin()이 판단한다. */
function secFetchSiteBlocked(req) {
  const raw = req && req.headers ? req.headers["sec-fetch-site"] : undefined;
  if (raw == null) return false;
  const site = String(raw).trim().toLowerCase();
  if (!site) return false;
  return site !== "same-origin" && site !== "same-site";
}

/* 앱 비밀번호(APP_PASSWORD) 검증.
 * - APP_PASSWORD가 비어 있으면 닫힘(503): 환경변수 누락으로 프록시가 열린 중계소가 되는 일을 막는다.
 * - X-App-Password 헤더를 trim 없이 그대로 받아 SHA-256 다이제스트끼리 timingSafeEqual로 비교한다.
 * - 값은 응답·로그 어디에도 남기지 않는다. */
function sha256Digest(value) {
  return crypto.createHash("sha256").update(String(value), "utf8").digest();
}

function verifyAppPassword(req) {
  const expected = process.env.APP_PASSWORD || "";
  if (!expected) {
    return { ok: false, status: 503, payload: { error: "서버 비밀번호 설정이 비어 있어요" } };
  }
  const candidate = req && req.headers ? req.headers["x-app-password"] : undefined;
  if (typeof candidate !== "string" || candidate.length === 0) {
    return { ok: false, status: 401, payload: { error: "앱 비밀번호가 필요해요. ⚙️ 설정에서 입력해 주세요.", authRequired: true } };
  }
  let match = false;
  try {
    match = crypto.timingSafeEqual(sha256Digest(expected), sha256Digest(candidate));
  } catch (e) {
    match = false;
  }
  if (!match) {
    return { ok: false, status: 401, payload: { error: "앱 비밀번호가 맞지 않아요. ⚙️ 설정에서 다시 확인해 주세요.", authRequired: true } };
  }
  return { ok: true };
}

/* ASK_ACCESS_TOKEN 환경변수가 설정됐을 때만 X-Router-Token 헤더 일치를 요구한다. 비어 있으면(기본) 기존처럼 열어 둔다. */
function accessTokenOk(req) {
  const expected = String(process.env.ASK_ACCESS_TOKEN || "").trim();
  if (!expected) return true;
  const given = String((req && req.headers && req.headers["x-router-token"]) || "");
  if (!given) return false;
  const a = Buffer.from(given, "utf8");
  const b = Buffer.from(expected, "utf8");
  if (a.length !== b.length) return false;
  try { return crypto.timingSafeEqual(a, b); } catch (e) { return false; }
}

async function callGemini(model, key, prompt, temperature, timeoutMs, images) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs || TIMEOUT_MS);
  const geminiParts = [];
  if (prompt) geminiParts.push({ text: prompt });
  (images || []).forEach((img) => {
    geminiParts.push({ inlineData: { mimeType: img.mimeType, data: img.data } });
  });
  if (!geminiParts.length) geminiParts.push({ text: "첨부한 사진을 자세히 보고 알려 주세요." });
  try {
    const res = await fetch(
      GEMINI_ENDPOINT + encodeURIComponent(model) + ":generateContent",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-goog-api-key": key
        },
        body: JSON.stringify({
          contents: [{ parts: geminiParts }],
          generationConfig: { temperature: temperature }
        }),
        signal: controller.signal
      }
    );
    if (!res.ok) {
      let detail = "";
      try {
        const err = await res.json();
        detail = err && err.error && err.error.message ? err.error.message : "";
      } catch (e) {}
      const error = new Error("HTTP " + res.status + (detail ? " - " + detail : ""));
      error.status = res.status;
      throw error;
    }
    const data = await res.json();
    const parts =
      data && data.candidates && data.candidates[0] && data.candidates[0].content
        ? data.candidates[0].content.parts || []
        : [];
    const text = parts.map((part) => (part && part.text) || "").join("").trim();
    if (!text) throw new Error("빈 응답");
    return text;
  } finally {
    clearTimeout(timer);
  }
}

/* ═══════════════ 새 AI 공식 정보 조회 (mode: "lookup") ═══════════════ */

function cleanLookupText(value, max) {
  return String(value == null ? "" : value)
    .replace(/[\u0000-\u001f]/g, " ")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, max || 120);
}

function decodeEntities(text) {
  return String(text || "")
    .replace(/&amp;/g, "&")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&#39;|&apos;/g, "'")
    .replace(/&nbsp;/g, " ")
    .replace(/&#x([0-9a-f]+);/gi, (m, hex) => {
      try { return String.fromCodePoint(parseInt(hex, 16)); } catch (e) { return ""; }
    })
    .replace(/&#(\d+);/g, (m, dec) => {
      try { return String.fromCodePoint(parseInt(dec, 10)); } catch (e) { return ""; }
    });
}

function webUrl(raw) {
  const s = cleanLookupText(raw, 500);
  if (!s) return "";
  try {
    const u = new URL(s);
    if (u.protocol === "http:") u.protocol = "https:";
    if (u.protocol !== "https:") return "";
    return u.toString();
  } catch (e) {
    return "";
  }
}

function hostOfUrl(raw) {
  const s = webUrl(raw);
  if (!s) return "";
  try {
    return new URL(s).hostname.toLowerCase().replace(/^www\./, "");
  } catch (e) {
    return "";
  }
}

function customScheme(raw) {
  const s = cleanLookupText(raw, 200);
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(s)) return "";
  if (/^https?:\/\//i.test(s)) return "";
  return s;
}

function wordsOf(text) {
  try {
    return String(text || "")
      .normalize("NFKC")
      .toLowerCase()
      .split(/[^\p{L}\p{N}]+/u)
      .filter(Boolean);
  } catch (e) {
    return String(text || "").toLowerCase().split(/[^a-z0-9가-힣]+/).filter(Boolean);
  }
}

function lookupTokens(name) {
  const raw = String(name || "").normalize("NFKC").toLowerCase();
  const parts = raw.split(/[\s·•\-_/|,()[\]{}]+/).filter(Boolean);
  const list = parts.filter((p) => p.length >= 2);
  if (!list.length && raw.trim()) list.push(raw.trim());
  return Array.from(new Set(list));
}

function withTimeout(promise, ms) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => resolve(null), Math.max(50, ms));
    Promise.resolve(promise).then(
      (value) => { clearTimeout(timer); resolve(value); },
      (error) => { clearTimeout(timer); reject(error); }
    );
  });
}

function fetchWithTimeout(url, options, ms) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), ms || 8000);
  return fetch(url, Object.assign({ signal: controller.signal }, options || {})).finally(() => {
    clearTimeout(timer);
  });
}

/* ═══════════════ lookup SSRF 방어: 공인 인터넷의 https 주소만 요청한다 ═══════════════ */

function ipv4Bytes(ip) {
  const parts = String(ip || "").split(".");
  if (parts.length !== 4) return null;
  const out = [];
  for (let i = 0; i < 4; i++) {
    if (!/^\d{1,3}$/.test(parts[i])) return null;
    const n = Number(parts[i]);
    if (n > 255) return null;
    out.push(n);
  }
  return out;
}

function isBlockedIpv4(b) {
  const a = b[0], c = b[1], d = b[2];
  if (a === 0) return true; /* 0.0.0.0/8 */
  if (a === 10) return true; /* 10.0.0.0/8 */
  if (a === 100 && c >= 64 && c <= 127) return true; /* 100.64.0.0/10 */
  if (a === 127) return true; /* 127.0.0.0/8 */
  if (a === 169 && c === 254) return true; /* 169.254.0.0/16 */
  if (a === 172 && c >= 16 && c <= 31) return true; /* 172.16.0.0/12 */
  if (a === 192 && c === 0 && (d === 0 || d === 2)) return true; /* 192.0.0.0/24, 192.0.2.0/24 */
  if (a === 192 && c === 88 && d === 99) return true; /* 192.88.99.0/24 (6to4 relay) */
  if (a === 192 && c === 168) return true; /* 192.168.0.0/16 */
  if (a === 198 && (c === 18 || c === 19)) return true; /* 198.18.0.0/15 */
  if (a === 198 && c === 51 && d === 100) return true; /* 198.51.100.0/24 */
  if (a === 203 && c === 0 && d === 113) return true; /* 203.0.113.0/24 */
  if (a >= 224) return true; /* 224.0.0.0/4, 240.0.0.0/4 */
  return false;
}

function ipv6Groups(addr) {
  let s = String(addr || "").trim().toLowerCase();
  if (!s) return null;
  if (s.indexOf("%") >= 0) return null; /* 영역 ID(fe80::1%eth0 등) 거부 */
  if (s.indexOf(".") >= 0) {
    const lastColon = s.lastIndexOf(":");
    if (lastColon < 0) return null;
    const v4 = ipv4Bytes(s.slice(lastColon + 1));
    if (!v4) return null;
    s = s.slice(0, lastColon + 1) + ((v4[0] << 8) | v4[1]).toString(16) + ":" + ((v4[2] << 8) | v4[3]).toString(16);
  }
  const halves = s.split("::");
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(":") : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  const missing = 8 - (left.length + right.length);
  if (halves.length === 2 ? missing < 1 : missing !== 0) return null;
  const groups = left.concat(new Array(Math.max(0, missing)).fill("0"), right);
  if (groups.length !== 8) return null;
  const out = [];
  for (let i = 0; i < groups.length; i++) {
    if (!/^[0-9a-f]{1,4}$/.test(groups[i])) return null;
    out.push(parseInt(groups[i], 16));
  }
  return out;
}

function isPublicIpv6(g) {
  if (g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0) return false; /* ::, ::1, ::ffff:x.x.x.x, ::x.x.x.x */
  if (g[0] === 0x0064 && g[1] === 0xff9b) return false; /* NAT64 64:ff9b::/96 */
  if (g[0] === 0x0100 && g[1] === 0 && g[2] === 0 && g[3] === 0) return false; /* 100::/64 discard */
  if (g[0] === 0x2002) return false; /* 6to4 2002::/16 */
  if ((g[0] & 0xe000) !== 0x2000) return false; /* 2000::/3 공인 유니캐스트 밖(루프백·ULA·링크로컬·멀티캐스트 등) */
  if (g[0] === 0x2001 && g[1] === 0x0000) return false; /* Teredo 2001::/32 */
  if (g[0] === 0x2001 && g[1] === 0x0db8) return false; /* 문서용 2001:db8::/32 */
  if (g[0] === 0x2001 && ((g[1] & 0xfff0) === 0x0010 || g[1] === 0x0020)) return false; /* ORCHID */
  if (g[0] === 0x2001 && g[1] === 0x0002 && g[2] === 0) return false; /* 벤치마크 2001:2::/48 */
  if ((g[0] & 0xfff0) === 0x3ff0) return false; /* 문서용 3fff::/20 */
  return true;
}

function isPublicIp(address) {
  const ip = String(address || "").trim().replace(/^\[|\]$/g, "");
  const family = net.isIP(ip);
  if (family === 4) {
    const b = ipv4Bytes(ip);
    return !!b && !isBlockedIpv4(b);
  }
  if (family === 6) {
    const g = ipv6Groups(ip);
    return !!g && isPublicIpv6(g);
  }
  return false;
}

/* 공인 인터넷의 https(기본 포트 443) 주소인지 검사한다.
 * - http·다른 스킴·기본 외 포트·계정정보 포함 주소 거부
 * - localhost·.localhost·.local·.internal·.home.arpa·.lan·단일 라벨 호스트 거부
 * - IPv4/IPv6 리터럴과 DNS 조회 결과 전부(A·AAAA)가 공인 대역이어야 통과 */
async function isSafePublicHttpsUrl(raw) {
  const text = String(raw == null ? "" : raw).trim();
  if (!text || text.length > 2048) return false;
  let u;
  try {
    u = new URL(text);
  } catch (e) {
    return false;
  }
  if (u.protocol !== "https:") return false;
  if (u.username || u.password) return false;
  if (u.port && u.port !== "443") return false;
  let host = String(u.hostname || "").toLowerCase();
  if (!host) return false;
  if (host.charAt(0) === "[") {
    const inner = host.slice(1, -1);
    return net.isIP(inner) === 6 && isPublicIp(inner);
  }
  host = host.replace(/\.+$/, "");
  if (!host) return false;
  if (host === "localhost" || host.endsWith(".localhost") || host.endsWith(".local") || host.endsWith(".internal") || host.endsWith(".home.arpa") || host.endsWith(".lan")) return false;
  if (host.indexOf(".") < 0) return false; /* 단일 라벨 = 내부 호스트명 */
  if (net.isIP(host) === 4) return isPublicIp(host);
  if (net.isIP(host) !== 0) return false;
  let addresses = [];
  try {
    addresses = await dns.promises.lookup(host, { all: true, verbatim: true });
  } catch (e) {
    return false;
  }
  if (!Array.isArray(addresses) || !addresses.length) return false;
  return addresses.every((entry) => entry && isPublicIp(entry.address));
}

/* redirect: "manual"로 한 홉씩 공인 https 주소인지 확인한 뒤에만 다음 주소로 넘어간다. */
async function safeFetchPublicHttps(url, opts, timeoutMs, maxRedirects) {
  const maxHops = maxRedirects == null ? 3 : maxRedirects;
  let current = String(url || "");
  for (let hop = 0; hop <= maxHops; hop++) {
    if (!(await isSafePublicHttpsUrl(current))) {
      const err = new Error("허용되지 않은 주소예요");
      err.code = "UNSAFE_URL";
      throw err;
    }
    const res = await fetchWithTimeout(current, Object.assign({}, opts || {}, { redirect: "manual" }), timeoutMs);
    if (res.status >= 300 && res.status < 400) {
      const location = res.headers.get("location");
      try { if (res.body && typeof res.body.cancel === "function") await res.body.cancel(); } catch (e) {}
      if (!location) return res;
      let next = "";
      try { next = new URL(location, current).toString(); } catch (e) { next = ""; }
      if (!next) {
        const err = new Error("허용되지 않은 주소예요");
        err.code = "UNSAFE_URL";
        throw err;
      }
      current = next;
      continue;
    }
    return res;
  }
  const err = new Error("리다이렉트가 너무 많아요");
  err.code = "TOO_MANY_REDIRECTS";
  throw err;
}

function parseJsonObject(text) {
  const cleaned = String(text || "").replace(/```json\s*/gi, "").replace(/```\s*/g, "");
  const start = cleaned.indexOf("{");
  const end = cleaned.lastIndexOf("}");
  if (start < 0 || end <= start) return null;
  try {
    const parsed = JSON.parse(cleaned.slice(start, end + 1));
    return parsed && typeof parsed === "object" ? parsed : null;
  } catch (e) {
    return null;
  }
}

function scoreItunesCandidate(name, r, rank, targetHost) {
  if (!r || !r.trackName) return -1;
  const tokens = lookupTokens(name);
  if (!tokens.length) return -1;
  const titleWords = wordsOf(r.trackName);
  const titleNorm = titleWords.join("");
  const bundleWords = wordsOf(r.bundleId);
  const sellerWords = wordsOf(r.sellerName || r.artistName || "");
  const sellerNorm = sellerWords.join("");

  let score = 0;
  let strong = 0;
  let matchedTokens = 0;

  tokens.forEach((tok) => {
    const n = tok.replace(/[\s\-_·•:.,!?()[\]{}'"’“”/|&~]+/g, "");
    const latin = KO_LATIN_ALIAS[tok] || "";
    const variants = Array.from(new Set([n, latin].filter(Boolean)));
    let hit = 0;
    let sellerOrBundle = false;
    variants.forEach((v) => {
      if (titleWords.indexOf(v) >= 0) hit = Math.max(hit, 4);
      else if (v.length >= 2 && titleNorm.indexOf(v) >= 0) hit = Math.max(hit, 2);
      if (bundleWords.indexOf(v) >= 0 || sellerWords.indexOf(v) >= 0 || (v.length >= 3 && sellerNorm.indexOf(v) >= 0)) {
        sellerOrBundle = true;
      }
    });
    if (hit) matchedTokens++;
    if (hit >= 4) strong++;
    score += hit;
    if (sellerOrBundle) score += 1;
    if (titleWords.length && variants.some((v) => titleWords[0] === v)) score += 4;
  });

  if (!matchedTokens) return -1;
  /* 한 낱말 조회는 앱 이름의 첫 낱말과 정확히 맞아야 한다(비슷한 다른 앱 방지). */
  if (tokens.length === 1 && !strong) return -1;
  /* 여러 낱말이면 앱 이름에 실제로 걸린 낱말이 하나 이상 있어야 한다. */
  if (!strong) return -1;

  const metaText = (String(r.trackName || "") + " " + String(r.description || "").slice(0, 300)).toLowerCase();
  if (/\bai\b|에이전트|agent|chat|gpt|assistant|음악|노래|이미지|검색|챗봇|바드|클로바/.test(metaText)) score += 2;

  const genre = String(r.primaryGenreName || "");
  if (/games|게임/i.test(genre)) {
    if (!/게임|game/i.test(name)) score -= 6;
  } else {
    score += 1;
  }
  if (rank === 0) score += 1;
  else if (rank > 2) score -= 1;

  if (targetHost) {
    const sh = hostOfUrl(r.sellerUrl);
    if (sh && (sh === targetHost || sh.endsWith("." + targetHost) || targetHost.endsWith("." + sh))) score += 4;
  }
  return score;
}

async function findITunesApp(name, targetHost) {
  const countries = ["kr", "us"];
  let best = null;
  for (let c = 0; c < countries.length; c++) {
    let results = [];
    try {
      const url = "https://itunes.apple.com/search?" +
        new URLSearchParams({ term: name, country: countries[c], entity: "software", limit: "10" }).toString();
      const res = await fetchWithTimeout(url, { headers: { Accept: "application/json", "User-Agent": LOOKUP_UA } }, 6000);
      if (!res.ok) continue;
      const data = await res.json();
      results = Array.isArray(data.results) ? data.results : [];
    } catch (e) {
      continue;
    }
    for (let i = 0; i < results.length; i++) {
      const r = results[i];
      const s = scoreItunesCandidate(name, r, i, targetHost);
      if (s >= 8 && (!best || s > best.score)) {
        best = {
          score: s,
          app: {
            trackId: r.trackId,
            trackName: cleanLookupText(r.trackName, 120),
            sellerName: cleanLookupText(r.sellerName || r.artistName, 120),
            bundleId: cleanLookupText(r.bundleId, 120),
            trackViewUrl: webUrl(r.trackViewUrl),
            sellerUrl: webUrl(r.sellerUrl),
            artworkUrl512: webUrl(r.artworkUrl512),
            artworkUrl100: webUrl(r.artworkUrl100),
            primaryGenreName: cleanLookupText(r.primaryGenreName, 40),
            genres: Array.isArray(r.genres) ? r.genres.map((g) => cleanLookupText(g, 30)).filter(Boolean).slice(0, 5) : [],
            description: cleanLookupText(r.description, 1800)
          }
        };
      }
    }
    if (best) break;
  }
  return best ? best.app : null;
}

/* 앱스토어 페이지의 '개발자의 개인정보 처리방침' 링크에서 공식 서비스 도메인을 찾는다.
 * 예: 버드 → bird.naver.com/terms/policy → https://bird.naver.com/ , Poe → poe.com/privacy → https://poe.com/ */
async function findOfficialSiteFromAppStore(app) {
  const pageUrl = app && app.trackViewUrl;
  if (!pageUrl) return "";
  let html = "";
  try {
    const res = await safeFetchPublicHttps(pageUrl, {
      headers: { "User-Agent": DESKTOP_UA, "Accept-Language": "ko-KR,ko;q=0.9", Accept: "text/html,application/xhtml+xml" }
    }, 6000, 3);
    html = (await res.text()).slice(0, 700000);
  } catch (e) {
    return "";
  }
  if (!html) return "";
  const byHost = {};
  const re = /<a\b([^>]*)>([\s\S]*?)<\/a>/gi;
  let m;
  while ((m = re.exec(html))) {
    const attrs = m[1] || "";
    const hrefMatch = /\bhref="(https?:\/\/[^"]+)"/i.exec(attrs);
    if (!hrefMatch) continue;
    let u;
    try {
      u = new URL(decodeEntities(hrefMatch[1]));
    } catch (e) {
      continue;
    }
    if (!/^https?:$/.test(u.protocol)) continue;
    const host = u.hostname.toLowerCase().replace(/^www\./, "");
    if (!host || EXCLUDE_LINK_HOSTS.test(host)) continue;
    const aria = /aria-label="([^"]*)"/i.exec(attrs);
    const label = cleanLookupText(
      ((aria && aria[1]) || "") + " " + String(m[2] || "").replace(/<[^>]+>/g, " "),
      140
    );
    let score = 0;
    if (/개인정보\s*처리방침|privacy\s*policy|privacy/i.test(label)) score += 10;
    if (/개발자\s*웹사이트|developer\s*(website|site)|웹사이트|website/i.test(label)) score += 12;
    if (/terms|policy|privacy|support|help/i.test(u.pathname)) score += 1;
    if (score <= 0) continue;
    const cur = byHost[host] || { host, best: 0, total: 0, count: 0 };
    if (score > cur.best) cur.best = score;
    cur.total += score;
    cur.count += 1;
    byHost[host] = cur;
  }
  const ranked = Object.values(byHost).sort((a, b) => b.best - a.best || b.total - a.total || b.count - a.count);
  if (!ranked.length || ranked[0].best < 10) return "";
  let host = ranked[0].host;
  host = host.replace(/^(login|auth|account|accounts|signin|signup)\./i, "");
  if (!host || EXCLUDE_LINK_HOSTS.test(host)) return "";
  return "https://" + host + "/";
}

function resolveUrl(href, base) {
  const s = cleanLookupText(href, 500);
  if (!s) return "";
  try {
    const u = new URL(s, base);
    if (u.protocol === "http:") u.protocol = "https:";
    if (u.protocol !== "https:") return "";
    return u.toString();
  } catch (e) {
    return "";
  }
}

/* ═══════════ 앱 직통 실행 링크(딥링크) 추출 ═══════════
 * 웹사이트가 앱을 여는 데 쓰는 값을 세 곳에서 확인해 쓴다.
 *   ① <meta property="al:ios:url"> · <meta name="apple-itunes-app" content="app-id=…, app-argument=…">
 *   ② .well-known/apple-app-site-association  (번들 ID·유니버설 링크 경로)
 *   ③ 사이트 HTML·메인 번들에 실제로 적힌 커스텀 스킴 중 번들 ID·브랜드 낱말과 맞는 것
 * 확인되지 않은 스킴은 만들지 않는다. */
const NON_APP_SCHEMES = /^(https?|itms-apps|itms-services|mailto|tel|sms|javascript|data|blob|file|ftp|about)$/i;

/* 사이트가 스킴을 HTML에 안 내놓는 앱은, 그 서비스가 자기 웹에서 실제로 쓰는 iOS 딥링크를
 * 출처를 확인한 값만 적어 둔다. (지어낸 값 금지) */
const KNOWN_APP_LINKS = [
  {
    bundleId: "com.naver.nep",
    host: "bird.naver.com",
    appUrl: "nep://feed",
    evidence: "bird.naver.com 웹 번들 assets/AppOnly-*.js — iOS 분기 href = `nep://${route}`, Android는 intent://…package=com.naver.nep"
  }
];

function schemeOfUrl(value) {
  const m = /^([a-z][a-z0-9+.-]*):/i.exec(String(value == null ? "" : value).trim());
  return m ? m[1].toLowerCase() : "";
}

function isAppSchemeUrl(value) {
  const scheme = schemeOfUrl(value);
  if (!scheme) return false;
  if (NON_APP_SCHEMES.test(scheme)) return false;
  return /^[a-z][a-z0-9+.-]*:\/\//i.test(String(value).trim());
}

function originOfUrl(raw) {
  const s = webUrl(raw);
  if (!s) return "";
  try {
    const u = new URL(s);
    return u.origin;
  } catch (e) {
    return "";
  }
}

/* head의 앱 관련 메타태그에서 iOS 딥링크·앱스토어 ID를 꺼낸다. */
function iosAppMeta(head) {
  const out = { deepLink: "", appStoreId: "", appName: "", universalHint: "" };
  const metas = String(head || "").match(/<meta\b[^>]*>/gi) || [];
  for (let i = 0; i < metas.length; i++) {
    const tag = metas[i];
    const prop = /(?:property|name)\s*=\s*["']([^"']+)["']/i.exec(tag);
    const content = /content\s*=\s*["']([^"']*)["']/i.exec(tag);
    if (!prop || !content) continue;
    const key = prop[1].trim().toLowerCase();
    const val = cleanLookupText(decodeEntities(content[1]), 500);
    if (!val) continue;
    if ((key === "al:ios:url" || key === "al:ios:app_argument") && !out.deepLink && isAppSchemeUrl(val)) {
      out.deepLink = val;
    } else if (key === "al:ios:app_store_id" && !out.appStoreId) {
      const id = val.replace(/[^0-9]/g, "");
      if (id) out.appStoreId = id.slice(0, 20);
    } else if (key === "al:ios:app_name" && !out.appName) {
      out.appName = val.slice(0, 80);
    } else if (key === "apple-itunes-app") {
      const idMatch = /app-id\s*=\s*([0-9]+)/i.exec(val);
      if (idMatch && !out.appStoreId) out.appStoreId = idMatch[1];
      const argMatch = /app-argument\s*=\s*([^,\s]+)/i.exec(val);
      if (argMatch) {
        const arg = decodeEntities(argMatch[1]);
        if (!out.deepLink && isAppSchemeUrl(arg)) out.deepLink = arg;
        else if (!out.universalHint && /^https?:\/\//i.test(arg)) out.universalHint = arg;
      }
    }
  }
  return out;
}

/* "6379BPE45W.com.naver.nep" → "com.naver.nep" */
function bundleIdFromAppId(appId) {
  const s = cleanLookupText(appId, 120);
  const dot = s.indexOf(".");
  const id = dot > 0 ? s.slice(dot + 1) : s;
  return /^[A-Za-z0-9][A-Za-z0-9._-]{2,120}$/.test(id) ? id : "";
}

/* 유니버설 링크 설정(AASA)을 읽어 번들 ID와 경로를 확인한다. */
async function fetchAasa(origin, timeoutMs) {
  if (!origin) return null;
  const urls = [
    origin + "/.well-known/apple-app-site-association",
    origin + "/apple-app-site-association"
  ];
  for (let i = 0; i < urls.length; i++) {
    try {
      const res = await safeFetchPublicHttps(urls[i], {
        headers: { "User-Agent": DESKTOP_UA, Accept: "application/json,text/plain,*/*" }
      }, timeoutMs || 3000, 2);
      if (!res.ok) continue;
      const text = (await res.text()).slice(0, 200000);
      if (!text || text.charAt(0) === "<") continue;
      const data = JSON.parse(text);
      const details = data && data.applinks && Array.isArray(data.applinks.details) ? data.applinks.details : [];
      const appIds = [];
      const paths = [];
      details.forEach((d) => {
        (Array.isArray(d.appIDs) ? d.appIDs : []).forEach((a) => {
          if (typeof a === "string" && appIds.indexOf(a) < 0) appIds.push(a);
        });
        (Array.isArray(d.components) ? d.components : []).forEach((c) => {
          const p = c && typeof c["/"] === "string" ? c["/"] : "";
          if (p && paths.indexOf(p) < 0 && paths.length < 12) paths.push(p);
        });
      });
      if (!appIds.length) continue;
      return { appIds: appIds.slice(0, 6), paths: paths };
    } catch (e) {
      continue;
    }
  }
  return null;
}

/* 스킴 이름이 될 수 있는 낱말만 모은다(이름·브랜드 별칭·번들 ID 마지막 조각·도메인 조각). */
function schemeTokens(name, bundleId, host) {
  const set = new Set();
  const add = (value) => {
    const w = String(value || "").toLowerCase().replace(/[^a-z0-9]/g, "");
    if (w.length >= 3 && w.length <= 24) set.add(w);
  };
  lookupTokens(name).forEach((t) => {
    add(t);
    const alias = KO_LATIN_ALIAS[t];
    if (alias) add(alias);
  });
  const parts = String(bundleId || "").toLowerCase().split(".").filter(Boolean);
  if (parts.length) add(parts[parts.length - 1]);
  String(host || "").split(".").forEach(add);
  return set;
}

/* 글 안에서 등장한 커스텀 스킴 후보 중 가장 자주 나온 것을 고른다. */
function findSchemeInText(text, tokens) {
  const hay = String(text || "");
  if (!hay) return "";
  const re = /([a-zA-Z][a-zA-Z0-9+.-]{2,24}):\/\//g;
  const counts = {};
  let m;
  let guard = 0;
  while ((m = re.exec(hay))) {
    if (guard++ > 60000) break;
    const scheme = m[1].toLowerCase();
    if (NON_APP_SCHEMES.test(scheme)) continue;
    if (tokens && tokens.size && !tokens.has(scheme)) continue;
    counts[scheme] = (counts[scheme] || 0) + 1;
  }
  let best = "";
  let bestCount = 0;
  Object.keys(counts).forEach((scheme) => {
    if (counts[scheme] > bestCount) { best = scheme; bestCount = counts[scheme]; }
  });
  return best;
}

/* 사이트 메인 번들까지 훑어 커스텀 스킴을 찾는다. 같은 출처 스크립트 최대 2개, 1.6MB까지. */
async function findSchemeInScripts(html, baseUrl, tokens, budgetMs) {
  if (!tokens || !tokens.size) return "";
  const srcs = [];
  const re = /<script\b[^>]*\bsrc\s*=\s*["']([^"']+)["']/gi;
  let m;
  while ((m = re.exec(String(html || ""))) && srcs.length < 6) {
    const abs = resolveUrl(decodeEntities(m[1]), baseUrl);
    if (abs) srcs.push(abs);
  }
  if (!srcs.length) return "";
  const baseHost = hostOfUrl(baseUrl);
  const deadline = Date.now() + Math.max(1500, budgetMs || 4000);
  let tried = 0;
  for (let i = 0; i < srcs.length && tried < 2; i++) {
    const host = hostOfUrl(srcs[i]);
    if (baseHost && host && host !== baseHost && !host.endsWith("." + baseHost)) continue;
    const left = deadline - Date.now();
    if (left < 900) break;
    tried += 1;
    try {
      const res = await safeFetchPublicHttps(srcs[i], {
        headers: { "User-Agent": LOOKUP_UA, Accept: "application/javascript,text/javascript,*/*" }
      }, Math.min(3500, left), 2);
      if (!res.ok) continue;
      const text = (await res.text()).slice(0, 1600000);
      const scheme = findSchemeInText(text, tokens);
      if (scheme) return scheme + "://";
    } catch (e) {
      continue;
    }
  }
  return "";
}

/* 확인된 스킴 표에서 번들 ID·도메인이 맞는 항목을 찾는다. */
function knownAppLink(bundleId, hosts) {
  const hostList = (Array.isArray(hosts) ? hosts : []).filter(Boolean);
  for (let i = 0; i < KNOWN_APP_LINKS.length; i++) {
    const row = KNOWN_APP_LINKS[i];
    if (bundleId && row.bundleId && bundleId.toLowerCase() === row.bundleId.toLowerCase()) return row;
    if (!bundleId && row.host && hostList.some((h) => h === row.host || h.endsWith("." + row.host))) return row;
  }
  return null;
}

function parseSiteHead(html, baseUrl) {
  const out = { title: "", description: "", siteName: "", icons: [], manifest: "", html: "" };
  const head = String(html || "").slice(0, 300000);
  out.html = String(html || "").slice(0, 400000);
  const titleMatch = /<title[^>]*>([\s\S]*?)<\/title>/i.exec(head);
  if (titleMatch) out.title = cleanLookupText(decodeEntities(titleMatch[1]), 120);
  const metas = head.match(/<meta\b[^>]*>/gi) || [];
  for (let i = 0; i < metas.length; i++) {
    const tag = metas[i];
    const prop = /(?:property|name)\s*=\s*["']([^"']+)["']/i.exec(tag);
    const content = /content\s*=\s*["']([^"']*)["']/i.exec(tag);
    if (!prop || !content) continue;
    const key = prop[1].toLowerCase();
    const val = cleanLookupText(decodeEntities(content[1]), 300);
    if (!val) continue;
    if (!out.description && (key === "description" || key === "og:description" || key === "twitter:description")) out.description = val;
    if (!out.siteName && key === "og:site_name") out.siteName = val;
    if (!out.title && (key === "og:title" || key === "twitter:title")) out.title = val;
  }
  const links = head.match(/<link\b[^>]*>/gi) || [];
  for (let i = 0; i < links.length; i++) {
    const tag = links[i];
    const rel = /rel\s*=\s*["']([^"']+)["']/i.exec(tag);
    const href = /href\s*=\s*["']([^"']+)["']/i.exec(tag);
    if (!rel || !href) continue;
    const rels = rel[1].toLowerCase();
    const abs = resolveUrl(decodeEntities(href[1]), baseUrl);
    if (!abs) continue;
    if (/apple-touch-icon/.test(rels)) {
      out.icons.push({ url: abs, weight: 5 });
    } else if (/manifest/.test(rels)) {
      out.manifest = abs;
    } else if (/(^|\s)icon(\s|$)|shortcut icon/.test(rels)) {
      const sizes = /sizes\s*=\s*["']([^"']+)["']/i.exec(tag);
      let weight = 2;
      if (sizes) {
        const n = parseInt(sizes[1], 10);
        if (n >= 180) weight = 3.2;
        else if (n >= 96) weight = 2.8;
        else if (n >= 64) weight = 2.4;
      }
      out.icons.push({ url: abs, weight: weight });
    }
  }
  return out;
}

async function fetchSiteInfo(url) {
  if (!url) return null;
  try {
    const res = await safeFetchPublicHttps(url, {
      headers: { "User-Agent": LOOKUP_UA, "Accept-Language": "ko-KR,ko;q=0.9", Accept: "text/html,application/xhtml+xml" }
    }, 5000, 3);
    const ct = String(res.headers.get("content-type") || "");
    if (ct && !/html|xml|text/i.test(ct)) return null;
    const html = (await res.text()).slice(0, 400000);
    if (!html) return null;
    const info = parseSiteHead(html, res.url || url);
    info.status = res.status;
    if (!info.icons.length && info.manifest) {
      try {
        const mr = await safeFetchPublicHttps(info.manifest, { headers: { "User-Agent": LOOKUP_UA } }, 3000, 2);
        if (mr.ok) {
          const mj = await mr.json();
          const icons = Array.isArray(mj.icons) ? mj.icons.slice() : [];
          const sizeOf = (ic) => {
            const m = /(\d+)\s*x\s*(\d+)/i.exec(String(ic && ic.sizes || ""));
            return m ? parseInt(m[1], 10) : 0;
          };
          icons.sort((a, b) => sizeOf(b) - sizeOf(a));
          icons.slice(0, 3).forEach((ic) => {
            const abs = resolveUrl(ic && ic.src, info.manifest);
            if (abs) info.icons.push({ url: abs, weight: 4 });
          });
        }
      } catch (e) {}
    }
    return info;
  } catch (e) {
    return null;
  }
}

async function checkImageUrl(url) {
  if (!url || !/^https:\/\//i.test(url)) return false;
  try {
    const res = await safeFetchPublicHttps(url, { headers: { "User-Agent": LOOKUP_UA, Accept: "image/*,*/*;q=0.5" } }, 3500, 2);
    const ct = String(res.headers.get("content-type") || "").toLowerCase();
    try { if (res.body && typeof res.body.cancel === "function") await res.body.cancel(); } catch (e) {}
    return res.status >= 200 && res.status < 400 && /^image\//.test(ct);
  } catch (e) {
    return false;
  }
}

async function callGeminiGrounding(model, key, prompt, timeoutMs) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs || 8000);
  try {
    const res = await fetch(
      GEMINI_ENDPOINT + encodeURIComponent(model) + ":generateContent",
      {
        method: "POST",
        headers: { "Content-Type": "application/json", "x-goog-api-key": key },
        body: JSON.stringify({
          contents: [{ parts: [{ text: prompt }] }],
          tools: [{ google_search: {} }],
          generationConfig: { temperature: 0.2 }
        }),
        signal: controller.signal
      }
    );
    if (!res.ok) {
      let detail = "";
      try {
        const err = await res.json();
        detail = err && err.error && err.error.message ? err.error.message : "";
      } catch (e) {}
      const error = new Error("HTTP " + res.status + (detail ? " - " + detail : ""));
      error.status = res.status;
      throw error;
    }
    const data = await res.json();
    const cand = data && data.candidates && data.candidates[0] ? data.candidates[0] : null;
    const parts = cand && cand.content && Array.isArray(cand.content.parts) ? cand.content.parts : [];
    const text = parts.map((p) => (p && p.text) || "").join("").trim();
    if (!text) throw new Error("빈 응답");
    const chunks = cand && cand.groundingMetadata && Array.isArray(cand.groundingMetadata.groundingChunks)
      ? cand.groundingMetadata.groundingChunks
      : [];
    const sources = chunks
      .map((c) => ({ uri: (c && c.web && c.web.uri) || "", title: (c && c.web && c.web.title) || "" }))
      .filter((s) => s.uri || s.title)
      .slice(0, 6);
    return { text: text, sources: sources };
  } finally {
    clearTimeout(timer);
  }
}

async function tryGeminiGrounding(name, target) {
  const keys = getKeys();
  if (!keys.length) return null;
  const prompt = `너는 AI 서비스 정보를 실시간 Google 검색으로 확인해 정리하는 도우미다. 아래 서비스의 공식 정보를 검색해서 JSON 하나만 답하라.

서비스 이름: ${name}
사용자가 적은 주소: ${target || "(없음)"}

반환 형식 (마크다운·설명 없이 순수 JSON):
{"role":"한 줄 역할 (예: 노래·음악 생성)","keywords":["이 AI를 고르면 좋은 한국어 요청 낱말 6~10개"],"guide":"이 AI에 프롬프트를 넣을 때의 작성 기준 1~2문장","url":"검색 결과에서 확인된 공식 웹사이트 주소 (https:// 포함, 불확실하면 빈 문자열)","appUrl":"검색 결과에서 확인된 iOS 앱 URL 스킴만 (예: xxx:// , 없으면 빈 문자열)","emoji":"서비스를 나타내는 이모지 1개"}

조건:
- 검색으로 확인된 사실만 적어라. 오늘 새로 나온 서비스라도 검색 결과가 있으면 반영하라.
- url은 검색 결과에 실제로 나온 그 서비스의 공식 주소만. 다른 AI 서비스(예: gemini.google.com)의 주소를 절대 넣지 마라. 모르면 빈 문자열.
- 사용자가 적은 주소가 있으면 그 주소의 서비스를 기준으로 설명하라.
- keywords는 '노래', '작곡', '가사'처럼 짧은 한국어 낱말 위주로.`;
  const deadline = Date.now() + 10000;
  for (let k = 0; k < Math.min(keys.length, 2); k++) {
    const left = deadline - Date.now();
    if (left < 1200) break;
    try {
      const r = await callGeminiGrounding(PRIMARY_MODEL, keys[k], prompt, Math.min(8000, left));
      const parsed = parseJsonObject(r.text);
      if (parsed) {
        return {
          parsed: parsed,
          url: cleanLookupText(parsed.url, 300),
          appUrl: cleanLookupText(parsed.appUrl, 120),
          sources: r.sources
        };
      }
    } catch (e) {
      const st = e && e.status;
      if (!(st === 429 || st === 400 || st === 403 || st === 404)) break;
      /* 429(무료 키 검색 그라운딩 한도 소진) 등은 다음 키로 한 번 더 시도 */
    }
  }
  return null;
}

function relatedToBrand(url, name, app, targetHost) {
  const host = hostOfUrl(url);
  if (!host) return false;
  if (targetHost && (host === targetHost || host.endsWith("." + targetHost) || targetHost.endsWith("." + host))) return true;
  const hostWords = wordsOf(host);
  const evidence = new Set();
  if (app) {
    const sh = hostOfUrl(app.sellerUrl);
    if (sh && (host === sh || host.endsWith("." + sh) || sh.endsWith("." + host))) return true;
    wordsOf(app.trackName).forEach((w) => { if (/[a-z0-9]{2,}/.test(w)) evidence.add(w); });
    wordsOf(app.bundleId).forEach((w) => { if (/[a-z0-9]{2,}/.test(w)) evidence.add(w); });
    wordsOf(app.sellerName).forEach((w) => { if (/[a-z0-9]{2,}/.test(w)) evidence.add(w); });
  }
  lookupTokens(name).forEach((w) => {
    evidence.add(w);
    const alias = KO_LATIN_ALIAS[w];
    if (alias) evidence.add(alias);
  });
  for (const token of evidence) {
    if (token.length < 2) continue;
    if (hostWords.some((hw) => hw === token || (hw.length >= 3 && hw.startsWith(token)) || (token.length >= 3 && token.startsWith(hw)))) return true;
    if (token.length >= 4 && host.indexOf(token) >= 0) return true;
  }
  return false;
}

function cleanKeywords(value) {
  const list = Array.isArray(value) ? value : [];
  const out = [];
  list.forEach((k) => {
    const w = cleanLookupText(k, 20);
    if (w && out.indexOf(w) < 0 && out.length < 12) out.push(w);
  });
  return out;
}

function mergeInfo(target, source) {
  if (!source || typeof source !== "object") return;
  if (!target.role && source.role) {
    const role = cleanLookupText(source.role, 60);
    if (role) target.role = role;
  }
  if (!target.keywords.length) {
    const keywords = cleanKeywords(source.keywords);
    if (keywords.length) target.keywords = keywords;
  }
  if (!target.guide && source.guide) {
    const guide = cleanLookupText(source.guide, 240);
    if (guide) target.guide = guide;
  }
  if (!target.emoji && source.emoji) {
    const emoji = cleanLookupText(source.emoji, 12);
    if (emoji) target.emoji = emoji;
  }
}

async function analyzeFactsWithGemini(name, officialUrl, app, site) {
  const keys = getKeys();
  if (!keys.length) return null;
  const facts = [];
  facts.push("서비스 이름: " + name);
  if (officialUrl) facts.push("공식 주소: " + officialUrl);
  if (app) {
    facts.push("앱스토어 앱 이름: " + (app.trackName || ""));
    facts.push("개발사: " + (app.sellerName || ""));
    if (Array.isArray(app.genres) && app.genres.length) facts.push("장르: " + app.genres.join(", "));
    if (app.description) facts.push("앱 설명: " + String(app.description).slice(0, 1200));
  }
  if (site) {
    if (site.title) facts.push("사이트 제목: " + site.title);
    if (site.description) facts.push("사이트 설명: " + site.description);
    if (site.siteName) facts.push("사이트 이름: " + site.siteName);
  }
  if (!app && !site) return null;
  const prompt = `너는 AI 도구 정보 정리 도우미다. 아래 제공된 사실만 근거로 서비스 정보를 JSON 하나만 답하라. 제공되지 않은 URL이나 사실을 지어내지 마라.

${facts.join("\n")}

반환 형식 (마크다운·설명 없이 순수 JSON):
{"role":"한국어 한 줄 역할 (25자 안팎)","keywords":["한국어 짧은 요청 낱말 6~10개"],"guide":"이 AI에 프롬프트를 넣을 때의 작성 기준 1~2문장","emoji":"서비스를 나타내는 이모지 1개"}

조건: 위 사실에 없는 기능은 추측하지 마라. keywords는 짧은 낱말 위주.`;
  const deadline = Date.now() + 8000;
  const models = [PRIMARY_MODEL, FALLBACK_MODEL];
  for (let k = 0; k < Math.min(keys.length, 2); k++) {
    for (let m = 0; m < models.length; m++) {
      const left = deadline - Date.now();
      if (left < 1200) return null;
      try {
        const text = await callGemini(models[m], keys[k], prompt, 0.3, Math.min(6000, left));
        const parsed = parseJsonObject(text);
        if (parsed) return parsed;
      } catch (e) {
        /* 다음 모델·키 시도 */
      }
    }
  }
  return null;
}

function fallbackMetadata(name, app, site, officialUrl) {
  const descSource = (site && (site.description || site.title)) || (app && app.description) || "";
  let role = "";
  if (site && site.description) role = site.description.split(/(?:[.!?。]|\s{2,})/)[0];
  else if (app && app.description) role = String(app.description).split(/\n|\.\s/)[0].replace(/^[●•\-–\s]+/, "");
  role = cleanLookupText(role, 50);
  if (!role) role = "직접 추가한 AI";

  const genreText = ((app && app.genres) || []).join(" ") + " " + ((app && app.primaryGenreName) || "");
  const haystack = [name, genreText, descSource].join(" ") + " " + String((app && app.description) || "").slice(0, 400);
  const kws = [];
  const add = (w) => {
    const v = cleanLookupText(w, 16);
    if (v && kws.indexOf(v) < 0 && kws.length < 10) kws.push(v);
  };
  add(String(name || "").toLowerCase());
  const host = hostOfUrl(officialUrl);
  if (host) add(host.replace(/^www\./, "").split(".")[0]);
  const map = [
    [/음악|노래|music|작곡/i, ["음악", "노래", "작곡", "가사", "음악생성"]],
    [/생산성|업무|productivity|일정/i, ["업무", "일정", "정리", "요약", "비서"]],
    [/쇼핑|예약|길찾기|지도|항공|여행/i, ["예약", "쇼핑", "일정", "길찾기", "정리"]],
    [/일상|라이프|life/i, ["일상", "질문", "대화", "검색"]],
    [/이미지|사진|그림|photo|image/i, ["이미지", "그림", "생성", "편집"]],
    [/영상|비디오|video/i, ["영상", "비디오", "생성"]],
    [/교육|공부|education/i, ["공부", "설명", "요약", "질문"]],
    [/챗|대화|chat|질문/i, ["대화", "질문", "요약", "번역"]],
    [/검색|search/i, ["검색", "정보", "요약"]]
  ];
  map.forEach((pair) => {
    if (pair[0].test(haystack)) pair[1].forEach(add);
  });
  if (kws.length < 3) ["질문", "요약", "초안"].forEach(add);

  const guide = `${cleanLookupText(name, 24)}에는 ${role !== "직접 추가한 AI" ? role : "요청한 작업"}에 맞춰 바로 쓸 수 있는 완성본으로 만들고, 확인되지 않은 내용은 '확인 불가'로 표시하도록 요청하세요.`;

  let emoji = "🤖";
  if (/음악|노래|music|suno/i.test(haystack)) emoji = "🎵";
  else if (/버드|bird/i.test(haystack)) emoji = "🐦";
  else if (/검색|search|퍼플렉시티/i.test(haystack)) emoji = "🔎";
  else if (/이미지|그림|image|미드저니/i.test(haystack)) emoji = "🎨";
  else if (/글쓰기|글짓기|작문/i.test(haystack)) emoji = "✍️";
  return { role: cleanLookupText(role, 60), keywords: kws, guide: cleanLookupText(guide, 240), emoji: emoji };
}

async function handleLookup(res, body) {
  const started = Date.now();
  const name = cleanLookupText(body.name, 80);
  const target = cleanLookupText(body.target, 300);
  if (!name) {
    sendJson(res, 400, { ok: false, error: "AI 이름이 비어 있어요" });
    return;
  }
  /* 사용자가 적은 주소는 공인 https 주소일 때만 받아들인다(사설 IP·내부 호스트·http는 버린다). */
  const rawGivenWeb = webUrl(target);
  const givenWeb = rawGivenWeb && (await isSafePublicHttpsUrl(rawGivenWeb)) ? rawGivenWeb : "";
  const givenScheme = customScheme(target);
  const targetHost = hostOfUrl(givenWeb);

  /* 1) 앱스토어(iTunes) 실시간 조회 + Gemini 검색 그라운딩을 동시에 시도 */
  const [app, grounded] = await Promise.all([
    withTimeout(findITunesApp(name, targetHost), 6500).catch(() => null),
    withTimeout(tryGeminiGrounding(name, target), 10500).catch(() => null)
  ]);

  /* 2) 공식 웹 주소: 사용자가 적은 주소 > 앱 판매자 웹사이트 > 앱스토어 개인정보 링크 도메인 > 검색 그라운딩(브랜드 검증) */
  let officialUrl = "";
  let urlSource = "";
  if (givenWeb) {
    officialUrl = givenWeb;
    urlSource = "input";
  } else if (app && app.sellerUrl) {
    const seller = webUrl(app.sellerUrl);
    if (seller && (await isSafePublicHttpsUrl(seller))) { officialUrl = seller; urlSource = "itunes-seller"; }
  }
  if (!officialUrl && app) {
    const fromStore = await withTimeout(findOfficialSiteFromAppStore(app), Math.max(1200, Math.min(6000, 9000 - (Date.now() - started)))).catch(() => "");
    if (fromStore && (await isSafePublicHttpsUrl(fromStore))) { officialUrl = fromStore; urlSource = "appstore-privacy"; }
  }
  if (!officialUrl && grounded && grounded.url) {
    const cand = webUrl(grounded.url);
    if (cand && relatedToBrand(cand, name, app, targetHost) && (await isSafePublicHttpsUrl(cand))) {
      officialUrl = cand;
      urlSource = "grounding";
    }
  }

  /* 3) 공식 사이트 헤드(아이콘·설명)·유니버설 링크 설정(AASA)을 함께 조회 */
  let site = null;
  let aasa = null;
  if (officialUrl) {
    const origin = originOfUrl(officialUrl);
    const left = Math.min(5000, 18000 - (Date.now() - started));
    if (left > 1000) {
      const pair = await Promise.all([
        withTimeout(fetchSiteInfo(officialUrl), left).catch(() => null),
        withTimeout(fetchAasa(origin, 3000), Math.min(3500, left + 600)).catch(() => null)
      ]);
      site = pair[0];
      aasa = pair[1];
    }
  }

  /* 4) 아이콘: (1) 앱스토어 공식 앱 아이콘 > (2) 공식 사이트 apple-touch-icon/icon > (3) 확실한 도메인의 파비콘 > 이모지 */
  let iconUrl = "";
  let iconSource = "";
  const artwork = app ? (webUrl(app.artworkUrl512) || webUrl(app.artworkUrl100)) : "";
  if (artwork) {
    iconUrl = artwork;
    iconSource = "appstore";
  }
  if (!iconUrl && site && Array.isArray(site.icons) && site.icons.length) {
    const sorted = site.icons.slice().sort((a, b) => b.weight - a.weight);
    for (let i = 0; i < Math.min(sorted.length, 4); i++) {
      if (await withTimeout(checkImageUrl(sorted[i].url), 3200).catch(() => false)) {
        iconUrl = sorted[i].url;
        iconSource = "site";
        break;
      }
    }
  }
  if (!iconUrl && officialUrl) {
    const h = hostOfUrl(officialUrl);
    if (h) {
      iconUrl = "https://www.google.com/s2/favicons?domain=" + encodeURIComponent(h) + "&sz=128";
      iconSource = "favicon";
    }
  }

  /* 5) 역할·키워드·프롬프트 기준: 그라운딩 결과 → 수집한 사실 기반 Gemini → 규칙 기반 폴백 */
  const merged = { role: "", keywords: [], guide: "", emoji: "" };
  if (grounded && grounded.parsed) mergeInfo(merged, grounded.parsed);
  const needMore = !merged.role || !merged.keywords.length || !merged.guide;
  if (needMore && (app || site) && 25000 - (Date.now() - started) > 2500) {
    const facts = await withTimeout(
      analyzeFactsWithGemini(name, officialUrl, app, site),
      Math.max(1500, Math.min(8000, 27000 - (Date.now() - started)))
    ).catch(() => null);
    if (facts) mergeInfo(merged, facts);
  }
  const fb = fallbackMetadata(name, app, site, officialUrl);
  if (!merged.role) merged.role = fb.role;
  if (!merged.keywords.length) merged.keywords = fb.keywords;
  if (!merged.guide) merged.guide = fb.guide;
  if (!merged.emoji) merged.emoji = fb.emoji;

  /* 6) 연결 주소: 공식 웹 주소 → 없으면 앱스토어 공식 페이지(지어낸 주소 금지) */
  let url = officialUrl;
  let finalUrlSource = urlSource;
  if (!url && app && app.trackViewUrl) {
    url = webUrl(app.trackViewUrl);
    finalUrlSource = "appstore-page";
  }

  /* 7) appUrl — 앱을 한 번에 여는 직통 링크. 확인된 값만 쓴다.
   *    (1) 사용자가 적은 스킴  (2) 사이트 head의 al:ios:url·apple-itunes-app app-argument
   *    (3) 번들 ID·도메인으로 확인된 값 표  (4) 사이트 HTML에 실제로 적힌 스킴
   *    (5) 사이트 메인 번들에 적힌 스킴  (6) 검색 그라운딩 값(사이트 HTML에 있을 때만) */
  const appBundleId = (app && app.bundleId) || (aasa && aasa.appIds.length ? bundleIdFromAppId(aasa.appIds[0]) : "");
  const siteHosts = [hostOfUrl(officialUrl), targetHost].filter(Boolean);
  const tokens = schemeTokens(name, appBundleId, siteHosts[0] || "");
  const headMeta = site ? iosAppMeta(site.html) : { deepLink: "", appStoreId: "", appName: "", universalHint: "" };

  let appUrl = givenScheme;
  let appUrlSource = givenScheme ? "input" : "";
  if (!appUrl && headMeta.deepLink) { appUrl = headMeta.deepLink; appUrlSource = "meta"; }
  if (!appUrl) {
    const known = knownAppLink(appBundleId, siteHosts);
    if (known) { appUrl = known.appUrl; appUrlSource = "known"; }
  }
  if (!appUrl && site) {
    const fromHtml = findSchemeInText(site.html, tokens);
    if (fromHtml) { appUrl = fromHtml + "://"; appUrlSource = "site-html"; }
  }
  if (!appUrl && site && 26000 - (Date.now() - started) > 2500) {
    const fromBundle = await withTimeout(
      findSchemeInScripts(site.html, officialUrl, tokens, Math.min(5000, 26000 - (Date.now() - started))),
      Math.min(6000, 27000 - (Date.now() - started))
    ).catch(() => "");
    if (fromBundle) { appUrl = fromBundle; appUrlSource = "site-bundle"; }
  }
  if (!appUrl && grounded && grounded.appUrl) {
    const s = cleanLookupText(grounded.appUrl, 120);
    if (/^[a-z][a-z0-9+.-]*:\/\//i.test(s) && !/^https?:/i.test(s)) {
      const scheme = s.split("://")[0].toLowerCase() + "://";
      if (site && site.html && site.html.toLowerCase().indexOf(scheme) >= 0) {
        appUrl = s;
        appUrlSource = "grounding";
      }
    }
  }

  /* 유니버설 링크 — 앱이 안 열릴 때 여는 웹 폴백 주소(사이트가 실제로 공개한 값만) */
  let universalUrl = headMeta.universalHint || "";
  if (!universalUrl && aasa && aasa.paths.length) {
    const exact = aasa.paths.filter((p) => p && p.charAt(0) === "/" && p.indexOf("*") < 0)[0] || "";
    const origin = originOfUrl(officialUrl);
    if (exact && origin) universalUrl = origin + exact;
  }

  sendJson(res, 200, {
    ok: true,
    name: name,
    role: merged.role,
    keywords: merged.keywords,
    guide: merged.guide,
    emoji: merged.emoji,
    url: url,
    appUrl: appUrl,
    appUrlSource: appUrlSource,
    universalUrl: universalUrl,
    appBundleId: appBundleId,
    iconUrl: iconUrl,
    iconSource: iconSource,
    urlSource: finalUrlSource,
    appStoreUrl: app && app.trackViewUrl ? app.trackViewUrl : "",
    match: app ? { trackName: app.trackName, sellerName: app.sellerName, bundleId: app.bundleId } : null,
    grounded: !!(grounded && grounded.parsed),
    elapsedMs: Date.now() - started
  });
}

module.exports = async function handler(req, res) {
  if (req.method === "OPTIONS") {
    res.statusCode = 204;
    res.setHeader("Allow", "GET, POST, OPTIONS");
    res.end();
    return;
  }

  const keys = getKeys();

  if (req.method === "GET" || req.method === "HEAD") {
    /* index.html의 probeServerApi()가 쓰는 server·configured·authRequired 세 값만 내려준다. */
    sendJson(res, 200, {
      server: true,
      configured: keys.length > 0,
      authRequired: Boolean(process.env.APP_PASSWORD)
    });
    return;
  }

  if (req.method !== "POST") {
    res.setHeader("Allow", "GET, POST, OPTIONS");
    sendJson(res, 405, { error: "POST 또는 GET만 받아요" });
    return;
  }

  if (!sameOrigin(req)) {
    sendJson(res, 403, { error: "이 앱의 화면에서만 부를 수 있어요" });
    return;
  }

  /* 브라우저가 교차 사이트(cross-site) 요청이라고 알려 주면 막는다. */
  if (secFetchSiteBlocked(req)) {
    sendJson(res, 403, { error: "이 앱의 화면에서만 부를 수 있어요" });
    return;
  }

  /* 모든 POST(chat·lookup 모두)는 앱 비밀번호가 있어야 한다. 속도 제한을 세기 전에 먼저 막는다. */
  const appPass = verifyAppPassword(req);
  if (!appPass.ok) {
    sendJson(res, appPass.status, appPass.payload);
    return;
  }

  /* 모든 POST에 공통인 속도 제한(본문을 읽기 전에 먼저 센다). */
  const chatLimit = checkRateLimit(req, "chat");
  if (!chatLimit.allowed) {
    res.setHeader("Retry-After", String(chatLimit.retryAfter));
    sendJson(res, 429, { error: "요청이 너무 많아요. 잠시 후 다시 시도해 주세요.", retryAfter: chatLimit.retryAfter });
    return;
  }

  /* ASK_ACCESS_TOKEN이 설정됐을 때만 토큰 헤더를 요구한다(기본은 비어 있어 그대로 동작). */
  if (!accessTokenOk(req)) {
    sendJson(res, 401, { error: "접근 토큰이 필요해요" });
    return;
  }

  let body;
  try {
    body = await readJsonBody(req);
  } catch (error) {
    sendJson(res, 400, { error: error.message });
    return;
  }

  /* 모델 화이트리스트 — 비어 있지 않게 온 model이 허용된 2종이 아니면 즉시 거부한다. */
  const requestedModel = body && body.model != null ? String(body.model).replace(/^models\//, "").trim() : "";
  if (requestedModel && !ALLOWED_MODELS.has(requestedModel)) {
    sendJson(res, 400, { error: "허용되지 않은 모델이에요" });
    return;
  }

  /* 새 AI 추가용 실시간 조회 — Gemini 키가 없어도 iTunes/사이트 메타로 동작한다. */
  if (body && body.mode === "lookup") {
    const lookupLimit = checkRateLimit(req, "lookup");
    if (!lookupLimit.allowed) {
      res.setHeader("Retry-After", String(lookupLimit.retryAfter));
      sendJson(res, 429, { error: "조회 요청이 너무 많아요. 잠시 후 다시 시도해 주세요.", retryAfter: lookupLimit.retryAfter });
      return;
    }
    try {
      await handleLookup(res, body);
    } catch (error) {
      sendJson(res, 200, {
        ok: false,
        error: scrub(error && error.message ? error.message : "조회 오류", keys)
      });
    }
    return;
  }

  if (!keys.length) {
    sendJson(res, 500, { error: "서버에 Gemini 키가 설정되지 않았어요" });
    return;
  }

  const prompt = buildPrompt(body);
  const images = sanitizeImages(body && body.images);
  if (!prompt && !images.length) {
    sendJson(res, 400, { error: "물어볼 내용(prompt)이나 사진이 필요해요" });
    return;
  }

  const temperature = Number.isFinite(Number(body.temperature))
    ? Math.min(1, Math.max(0, Number(body.temperature)))
    : DEFAULT_TEMPERATURE;
  const models = getModels(body.model);
  const attempts = [];

  for (let k = 0; k < keys.length; k++) {
    const key = keys[k];
    for (let m = 0; m < models.length; m++) {
      const model = models[m];
      try {
        const text = await callGemini(model, key, prompt.slice(0, MAX_PROMPT_CHARS), temperature, TIMEOUT_MS, images);
        sendJson(res, 200, { text: text, model: model, keyIndex: k + 1 });
        return;
      } catch (error) {
        attempts.push({
          model: model,
          keyIndex: k + 1,
          reason: scrub(error && error.message ? error.message : "오류", keys)
        });
      }
    }
  }

  sendJson(res, 502, { error: "모든 키·모델에서 응답을 받지 못했어요", attempts: attempts });
};
