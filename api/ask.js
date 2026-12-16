/* /api/ask — Vercel 서버리스 함수
 *
 * 브라우저에 Gemini API 키를 두지 않고, Vercel 환경변수로만 구글 Gemini를 호출한다.
 *   GEMINI_API_KEY_1 (메인) → 실패·한도 초과 시 GEMINI_API_KEY_2 (백업) 자동 폴백
 *
 * 요청 (JSON)
 *   { prompt, model?, temperature? }              ← 프롬프트 문자열 하나
 *   { systemPrompt, userPrompt, model? }          ← 시스템/사용자 프롬프트를 나눠 보내도 됨
 * 응답 (JSON)
 *   { text, model, keyIndex }                     ← 성공
 *   { error, attempts }                           ← 모두 실패
 *
 * 키 값은 응답·오류 메시지·로그 어디에도 남기지 않는다.
 */

const GEMINI_ENDPOINT = "https://generativelanguage.googleapis.com/v1beta/models/";
const PRIMARY_MODEL = "gemini-3.5-flash-lite";
const FALLBACK_MODEL = "gemini-3.8-flash";
const DEFAULT_TEMPERATURE = 0.3;
const TIMEOUT_MS = 25000;
const MAX_BODY_BYTES = 200 * 1024;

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
  if (wanted) list.push(wanted);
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

function scrub(text, keys) {
  let out = String(text || "");
  keys.forEach((key) => {
    if (key) out = out.split(key).join("***");
  });
  return out.replace(/AIza[0-9A-Za-z_\-]{10,}/g, "***").slice(0, 300);
}

function sameOrigin(req) {
  const origin = req.headers.origin;
  if (!origin) return true; // 브라우저 밖(서버·curl)에서 온 요청
  const host = req.headers.host || "";
  try {
    return new URL(origin).host === host;
  } catch (e) {
    return false;
  }
}

async function callGemini(model, key, prompt, temperature) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);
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
          contents: [{ parts: [{ text: prompt }] }],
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

module.exports = async function handler(req, res) {
  if (req.method === "OPTIONS") {
    res.statusCode = 204;
    res.setHeader("Allow", "GET, POST, OPTIONS");
    res.end();
    return;
  }

  const keys = getKeys();

  if (req.method === "GET" || req.method === "HEAD") {
    sendJson(res, 200, {
      server: true,
      configured: keys.length > 0,
      keys: keys.length,
      primaryModel: PRIMARY_MODEL,
      fallbackModel: FALLBACK_MODEL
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

  if (!keys.length) {
    sendJson(res, 500, { error: "서버에 Gemini 키가 설정되지 않았어요" });
    return;
  }

  let body;
  try {
    body = await readJsonBody(req);
  } catch (error) {
    sendJson(res, 400, { error: error.message });
    return;
  }

  const prompt = buildPrompt(body);
  if (!prompt) {
    sendJson(res, 400, { error: "물어볼 내용(prompt)이 비어 있어요" });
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
        const text = await callGemini(model, key, prompt.slice(0, 60000), temperature);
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
