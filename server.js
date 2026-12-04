import "dotenv/config";
import crypto from "crypto";
import express from "express";
import http from "http";
import path from "path";
import { fileURLToPath } from "url";
import { WebSocketServer } from "ws";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT || 8080);
const GROQ_API_KEY = (process.env.GROQ_API_KEY || "").trim();
const GEMINI_API_KEY = (process.env.GEMINI_API_KEY || "").trim();
const BRIDGE_ACCESS_TOKEN = (process.env.BRIDGE_ACCESS_TOKEN || "").trim();
const TWILIO_ACCOUNT_SID = (process.env.TWILIO_ACCOUNT_SID || "").trim();
const TWILIO_AUTH_TOKEN = (process.env.TWILIO_AUTH_TOKEN || "").trim();
const TWILIO_PHONE_NUMBER = (process.env.TWILIO_PHONE_NUMBER || "").trim();

const ALLOWED_LANGS = new Set([
  "auto", "en", "simple-en", "hi", "hinglish", "es", "fr", "de", "ja", "ko",
  "zh", "ar", "pt", "it", "ru", "tr", "nl", "pl", "sv", "vi", "th", "id",
  "uk", "el", "he", "bn", "ta", "ur", "sw"
]);

const TWILIO_SAY_LANG = {
  en: "en-US", "simple-en": "en-US", hi: "hi-IN", hinglish: "en-IN",
  es: "es-ES", fr: "fr-FR", de: "de-DE", ja: "ja-JP", ko: "ko-KR",
  zh: "zh-CN", ar: "ar-SA", pt: "pt-BR", it: "it-IT", ru: "ru-RU",
  tr: "tr-TR", nl: "nl-NL", pl: "pl-PL", sv: "sv-SE", vi: "vi-VN",
  th: "th-TH", id: "id-ID", uk: "uk-UA", el: "el-GR", he: "he-IL",
  bn: "bn-IN", ta: "ta-IN", ur: "ur-PK", sw: "sw-KE"
};

const LANG_DISPLAY_NAME = {
  auto: "the detected language",
  en: "English",
  "simple-en": "simple, short everyday English",
  hi: "Hindi (Devanagari script)",
  hinglish: "natural conversational Hinglish (spoken Hindi written in Roman/English letters mixed with everyday English)",
  es: "Spanish", fr: "French", de: "German", ja: "Japanese", ko: "Korean",
  zh: "Chinese (Simplified)", ar: "Arabic", pt: "Portuguese", it: "Italian",
  ru: "Russian", tr: "Turkish", nl: "Dutch", pl: "Polish", sv: "Swedish",
  vi: "Vietnamese", th: "Thai", id: "Indonesian", uk: "Ukrainian", el: "Greek",
  he: "Hebrew", bn: "Bengali", ta: "Tamil", ur: "Urdu", sw: "Swahili"
};

const GROQ_WHISPER_MODELS = ["whisper-large-v3-turbo", "whisper-large-v3"];
const GROQ_CHAT_MODELS = ["llama-3.1-8b-instant", "llama-3.3-70b-versatile"];

const PREFERRED_GEMINI_MODELS = [
  "gemini-flash-lite-latest",
  "gemini-flash-latest",
  "gemini-2.5-flash-lite",
  "gemini-2.5-flash"
];
let cachedGeminiModel = null;
let cachedSupportsThinkingZero = true;
const rateLimitedModels = new Map(); // model -> cooldown expiry ms

// Active call rooms: roomId -> { hostLang, guestLang, hostWs, guestWs, twilioWs, twilioStreamSid, twilioCallSid, createdAt }
const rooms = new Map();

const app = express();
app.set("trust proxy", 1);
app.use((req, res, next) => {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type, X-Parlance-Token");
  if (req.method === "OPTIONS") {
    return res.sendStatus(204);
  }
  next();
});
app.use(express.json({ limit: "12mb" }));
app.use(express.urlencoded({ extended: false }));

function sanitizeLang(code, fallback = "en") {
  const c = String(code || "").trim().toLowerCase();
  return ALLOWED_LANGS.has(c) ? c : fallback;
}

function isValidRoomId(id) {
  return /^[a-f0-9]{12}$/i.test(String(id || ""));
}

function isValidE164(phone) {
  return /^\+[1-9]\d{6,14}$/.test(String(phone || "").trim());
}

function escapeXml(str) {
  return String(str || "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

function normalizeHttpsUrl(raw) {
  let u = String(raw || "").trim().replace(/\/+$/, "");
  if (!u) return "";
  if (!/^https?:\/\//i.test(u)) {
    u = "https://" + u;
  }
  const isLocal = /^http:\/\/(localhost|127\.0\.0\.1)(:|\/|$)/i.test(u);
  if (!isLocal && /^http:\/\//i.test(u)) {
    u = u.replace(/^http:\/\//i, "https://");
  }
  return u;
}

function getPublicBaseUrl(req) {
  const envUrl = normalizeHttpsUrl(process.env.PUBLIC_BASE_URL || "");
  if (envUrl) return envUrl;
  const protoRaw = String(req.headers["x-forwarded-proto"] || req.protocol || "https");
  const proto = protoRaw.split(",")[0].trim() || "https";
  const hostRaw = String(req.headers["x-forwarded-host"] || req.get("host") || "");
  const host = hostRaw.split(",")[0].trim();
  return normalizeHttpsUrl(`${proto}://${host}`);
}

function toWebSocketBase(httpBaseUrl) {
  const normalized = normalizeHttpsUrl(httpBaseUrl);
  const isLocal = /^http:\/\/(localhost|127\.0\.0\.1)(:|\/|$)/i.test(normalized);
  if (isLocal) return normalized.replace(/^http:\/\//i, "ws://");
  return normalized.replace(/^https?:\/\//i, "wss://");
}

function requireAccessToken(req, res, next) {
  if (!BRIDGE_ACCESS_TOKEN) return next();
  const provided = String(req.headers["x-parlance-token"] || "").trim();
  if (!provided) return res.status(401).json({ error: "Missing X-Parlance-Token header" });
  const a = Buffer.from(provided);
  const b = Buffer.from(BRIDGE_ACCESS_TOKEN);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return res.status(403).json({ error: "Invalid access token" });
  }
  next();
}

function verifyTwilioSignature(req) {
  if (!TWILIO_AUTH_TOKEN) return true;
  const sig = String(req.headers["x-twilio-signature"] || "").trim();
  if (!sig) return false;
  const host = String(req.headers["x-forwarded-host"] || req.get("host") || "").split(",")[0].trim();
  const candidateBases = new Set([
    getPublicBaseUrl(req),
    host ? `https://${host}` : "",
    host ? `http://${host}` : ""
  ].filter(Boolean));

  const params = req.method === "POST" && req.body && typeof req.body === "object" ? req.body : {};
  const sortedKeys = Object.keys(params).sort();
  const sigBuf = Buffer.from(sig);

  for (const base of candidateBases) {
    let data = `${base}${req.originalUrl}`;
    for (const k of sortedKeys) {
      data += k + String(params[k] ?? "");
    }
    const expected = crypto.createHmac("sha1", TWILIO_AUTH_TOKEN).update(data).digest("base64");
    const expBuf = Buffer.from(expected);
    if (sigBuf.length === expBuf.length && crypto.timingSafeEqual(sigBuf, expBuf)) {
      return true;
    }
  }
  console.warn("[Twilio] Signature mismatch for", req.originalUrl, "host:", host);
  return false;
}

function verifyTwilioRequest(req, room) {
  if (verifyTwilioSignature(req)) return true;
  // Fallback: verify the per-call 128-bit cryptographic secret issued solely to Twilio in Calls.json
  const provided = String(req.query.s || "").trim();
  const expected = String(room?.webhookSecret || "").trim();
  if (provided && expected) {
    const a = Buffer.from(provided);
    const b = Buffer.from(expected);
    if (a.length === b.length && crypto.timingSafeEqual(a, b)) {
      return true;
    }
  }
  return false;
}

function isSilentWavBase64(b64) {
  try {
    const buf = Buffer.from(String(b64 || ""), "base64");
    const pcmOffset = 44;
    if (buf.length <= pcmOffset + 320) return true;
    const sampleRate = buf.readUInt32LE(24) || 16000;
    const sampleCount = Math.floor((buf.length - pcmOffset) / 2);
    if (sampleCount <= 0) return true;
    const durationMs = (sampleCount / Math.max(8000, sampleRate)) * 1000;
    if (durationMs < 200) return true;
    let sumSq = 0;
    let peak = 0;
    const step = Math.max(1, Math.floor(sampleCount / 800));
    let counted = 0;
    for (let i = 0; i < sampleCount; i += step) {
      const s = Math.abs(buf.readInt16LE(pcmOffset + i * 2) / 32768);
      if (s > peak) peak = s;
      sumSq += s * s;
      counted += 1;
    }
    const rms = Math.sqrt(sumSq / Math.max(1, counted));
    return rms < 0.0018 || peak < 0.008;
  } catch {
    return false;
  }
}

// MARK: - Gemini Translation Helper (Auto-discovers active Flash model)

async function discoverFlashModels() {
  if (!GEMINI_API_KEY) return [];
  try {
    const resp = await fetch("https://generativelanguage.googleapis.com/v1beta/models", {
      headers: { "x-goog-api-key": GEMINI_API_KEY }
    });
    if (!resp.ok) return [];
    const json = await resp.json();
    const list = (json.models || [])
      .filter((m) => Array.isArray(m.supportedGenerationMethods) && m.supportedGenerationMethods.includes("generateContent"))
      .map((m) => String(m.name || "").replace(/^models\//, ""))
      .filter((n) => {
        const l = n.toLowerCase();
        return l.includes("gemini") && l.includes("flash") && !l.includes("image") && !l.includes("tts") && !l.includes("2.0") && !l.includes("1.5");
      });
    return list.sort((a, b) => {
      const aLite = a.includes("lite");
      const bLite = b.includes("lite");
      if (aLite !== bLite) return aLite ? -1 : 1;
      const ap = a.includes("preview") || a.includes("exp");
      const bp = b.includes("preview") || b.includes("exp");
      if (ap !== bp) return ap ? 1 : -1;
      return b.localeCompare(a);
    });
  } catch {
    return [];
  }
}

// MARK: - Groq Speech-to-Text (Whisper) + Translation (LLM) Engine with Live Model Auto-Discovery

const WHISPER_HALLUCINATION_PHRASES = new Set([
  "thanks for watching", "thank you for watching", "subscribe",
  "like and subscribe", "subtitles by", "amara.org",
  "mbc", "music", "applause", "silence"
]);

let cachedGroqWhisperModel = null;
let cachedGroqChatModel = null;
let groqModelsCache = { fetchedAt: 0, whisper: [], chat: [] };

async function discoverGroqModels(forceRefresh = false) {
  if (!GROQ_API_KEY) return { whisper: [], chat: [] };
  const now = Date.now();
  if (!forceRefresh && groqModelsCache.fetchedAt && now - groqModelsCache.fetchedAt < 10 * 60 * 1000 && groqModelsCache.chat.length > 0) {
    return groqModelsCache;
  }
  try {
    const resp = await fetch("https://api.groq.com/openai/v1/models", {
      headers: { Authorization: `Bearer ${GROQ_API_KEY}` }
    });
    if (!resp.ok) return groqModelsCache;
    const json = await resp.json();
    const activeIds = (json?.data || [])
      .filter((m) => m && m.id && m.active !== false)
      .map((m) => String(m.id));

    const whisper = activeIds
      .filter((id) => id.toLowerCase().includes("whisper"))
      .sort((a, b) => {
        const at = a.toLowerCase().includes("turbo") ? 0 : 1;
        const bt = b.toLowerCase().includes("turbo") ? 0 : 1;
        return at - bt || a.localeCompare(b);
      });

    const chat = activeIds
      .filter((id) => {
        const l = id.toLowerCase();
        return !l.includes("whisper") &&
          !l.includes("tts") &&
          !l.includes("playai") &&
          !l.includes("orpheus") &&
          !l.includes("guard") &&
          !l.includes("embed") &&
          !l.includes("compound") &&
          !l.includes("vision") &&
          !l.includes("audio");
      })
      .sort((a, b) => {
        const score = (id) => {
          const l = id.toLowerCase();
          if (l.includes("instant") || l.includes("8b")) return 0;
          if (l.includes("scout") || l.includes("20b") || l.includes("flash") || l.includes("mini")) return 1;
          if (l.includes("llama") || l.includes("qwen") || l.includes("gpt-oss")) return 2;
          return 3;
        };
        return score(a) - score(b) || a.localeCompare(b);
      });

    groqModelsCache = { fetchedAt: now, whisper, chat };
    console.log("[Groq] Discovered models — whisper:", whisper.slice(0, 3), "chat:", chat.slice(0, 5));
    return groqModelsCache;
  } catch (e) {
    console.warn("[Groq] Model discovery failed:", e?.message || e);
    return groqModelsCache;
  }
}

function groqWhisperLangHint(code) {
  if (!code || code === "auto" || code === "hinglish") return null;
  if (code === "simple-en") return "en";
  return code;
}

async function transcribeWithGroq(audioBase64, sourceLang) {
  const wavBuf = Buffer.from(String(audioBase64 || ""), "base64");
  const langHint = groqWhisperLangHint(sourceLang);
  const now = Date.now();

  const discovered = await discoverGroqModels(false);
  const candidates = [];
  if (cachedGroqWhisperModel && (rateLimitedModels.get(`groq:${cachedGroqWhisperModel}`) || 0) <= now) {
    candidates.push(cachedGroqWhisperModel);
  }
  for (const m of [...discovered.whisper, ...GROQ_WHISPER_MODELS]) {
    if (!candidates.includes(m) && (rateLimitedModels.get(`groq:${m}`) || 0) <= now) {
      candidates.push(m);
    }
  }
  if (candidates.length === 0) candidates.push(...GROQ_WHISPER_MODELS);

  let lastErr = null;
  let sawRateLimit = false;
  for (const model of candidates) {
    const form = new FormData();
    form.append("file", new Blob([wavBuf], { type: "audio/wav" }), "audio.wav");
    form.append("model", model);
    form.append("response_format", "json");
    form.append("temperature", "0");
    if (langHint) {
      form.append("language", langHint);
    }

    const resp = await fetch("https://api.groq.com/openai/v1/audio/transcriptions", {
      method: "POST",
      headers: { Authorization: `Bearer ${GROQ_API_KEY}` },
      body: form
    });
    if (resp.ok) {
      cachedGroqWhisperModel = model;
      const json = await resp.json();
      const text = String(json?.text || "").trim();
      if (!text) return "";
      const normalized = text.toLowerCase().replace(/[^a-z0-9\s]/g, "").trim();
      if (WHISPER_HALLUCINATION_PHRASES.has(normalized)) {
        return "";
      }
      return text;
    }
    const errText = await resp.text();
    console.warn("[Groq] Whisper error", resp.status, model, errText.slice(0, 260));
    if (resp.status === 400 && errText.toLowerCase().includes("too short")) {
      return "";
    }
    lastErr = new Error(`Groq Whisper (${resp.status}): ${errText.slice(0, 180)}`);
    if (resp.status === 401 || resp.status === 403) {
      throw new Error("Invalid GROQ_API_KEY on server. Check GROQ_API_KEY in Render → Environment.");
    }
    if (resp.status === 404 || errText.toLowerCase().includes("decommissioned") || errText.toLowerCase().includes("model_not_found")) {
      if (cachedGroqWhisperModel === model) cachedGroqWhisperModel = null;
      rateLimitedModels.set(`groq:${model}`, Date.now() + 60 * 60 * 1000);
      continue;
    }
    if (resp.status === 429) {
      sawRateLimit = true;
      const retrySec = Math.min(8, Math.max(2, Number(resp.headers.get("retry-after")) || 3));
      rateLimitedModels.set(`groq:${model}`, Date.now() + retrySec * 1000);
      continue;
    }
  }
  if (sawRateLimit) {
    // Brief single retry after short backoff before giving up (handles burst 20 RPM smoothly)
    await new Promise((r) => setTimeout(r, 1800));
    const retryModel = cachedGroqWhisperModel || candidates[0];
    if (retryModel) {
      const form = new FormData();
      form.append("file", new Blob([wavBuf], { type: "audio/wav" }), "audio.wav");
      form.append("model", retryModel);
      form.append("response_format", "json");
      form.append("temperature", "0");
      if (langHint) form.append("language", langHint);
      const retryResp = await fetch("https://api.groq.com/openai/v1/audio/transcriptions", {
        method: "POST",
        headers: { Authorization: `Bearer ${GROQ_API_KEY}` },
        body: form
      });
      if (retryResp.ok) {
        const json = await retryResp.json();
        const text = String(json?.text || "").trim();
        const normalized = text.toLowerCase().replace(/[^a-z0-9\s]/g, "").trim();
        if (text && !WHISPER_HALLUCINATION_PHRASES.has(normalized)) return text;
        return "";
      }
    }
    throw new Error("Groq speech rate limit reached briefly. Pause 2 seconds and speak again.");
  }
  throw lastErr || new Error("Groq speech transcription failed.");
}

async function translateTextWithGroq(text, sourceLang, targetLang) {
  const cleanIn = String(text || "").trim();
  if (!cleanIn) return "";
  if (sourceLang === targetLang && sourceLang !== "auto" && sourceLang !== "hinglish" && sourceLang !== "simple-en") {
    return cleanIn;
  }

  const targetDesc = LANG_DISPLAY_NAME[targetLang] || targetLang;
  const sourceDesc = LANG_DISPLAY_NAME[sourceLang] || sourceLang;
  const now = Date.now();

  const discovered = await discoverGroqModels(false);
  const candidates = [];
  if (cachedGroqChatModel && (rateLimitedModels.get(`groq:${cachedGroqChatModel}`) || 0) <= now) {
    candidates.push(cachedGroqChatModel);
  }
  for (const m of [...discovered.chat, ...GROQ_CHAT_MODELS]) {
    if (!candidates.includes(m) && (rateLimitedModels.get(`groq:${m}`) || 0) <= now) {
      candidates.push(m);
    }
  }
  if (candidates.length === 0) candidates.push(...GROQ_CHAT_MODELS);

  let lastErr = null;
  let sawRateLimit = false;
  for (const model of candidates) {
    const resp = await fetch("https://api.groq.com/openai/v1/chat/completions", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${GROQ_API_KEY}`
      },
      body: JSON.stringify({
        model,
        temperature: 0.1,
        max_tokens: 85,
        messages: [
          {
            role: "system",
            content: "Live call interpreter. Reply ONLY with the natural spoken translation. No quotes or notes."
          },
          {
            role: "user",
            content: `${sourceDesc} -> ${targetDesc}: ${cleanIn}`
          }
        ]
      })
    });
    if (resp.ok) {
      cachedGroqChatModel = model;
      const json = await resp.json();
      const rawOut = String(json?.choices?.[0]?.message?.content || "").trim();
      return rawOut.replace(/^["'`]+|["'`]+$/g, "").trim();
    }
    const errText = await resp.text();
    console.warn("[Groq] Chat error", resp.status, model, errText.slice(0, 260));
    lastErr = new Error(`Groq Chat (${resp.status}): ${errText.slice(0, 180)}`);
    if (resp.status === 401 || resp.status === 403) {
      throw new Error("Invalid GROQ_API_KEY on server. Check GROQ_API_KEY in Render → Environment.");
    }
    if (resp.status === 404 || errText.toLowerCase().includes("decommissioned") || errText.toLowerCase().includes("model_not_found")) {
      if (cachedGroqChatModel === model) cachedGroqChatModel = null;
      rateLimitedModels.set(`groq:${model}`, Date.now() + 60 * 60 * 1000);
      continue;
    }
    if (resp.status === 429) {
      sawRateLimit = true;
      const retrySec = Math.min(8, Math.max(2, Number(resp.headers.get("retry-after")) || 3));
      rateLimitedModels.set(`groq:${model}`, Date.now() + retrySec * 1000);
      continue;
    }
  }
  if (sawRateLimit) {
    throw new Error("Groq translation rate limit reached briefly. Pause 2 seconds and try again.");
  }
  throw lastErr || new Error("Groq translation failed.");
}

async function translateWithGroq({ audioBase64, textInput, sourceLang, targetLang }) {
  if (!GROQ_API_KEY) {
    throw new Error("GROQ_API_KEY is not configured on the Call Bridge server.");
  }
  const transcript = audioBase64
    ? await transcribeWithGroq(audioBase64, sourceLang)
    : String(textInput || "").trim();
  if (!transcript) {
    return { transcript: "", translatedText: "" };
  }
  const translatedText = await translateTextWithGroq(transcript, sourceLang, targetLang);
  return { transcript, translatedText };
}

async function translateWithGemini({ audioBase64, textInput, sourceLang, targetLang }) {
  if (audioBase64 && isSilentWavBase64(audioBase64)) {
    return { transcript: "", translatedText: "" };
  }

  // When GROQ_API_KEY is configured, use Groq exclusively so stale/deprecated Gemini keys never break calls
  if (GROQ_API_KEY) {
    return await translateWithGroq({ audioBase64, textInput, sourceLang, targetLang });
  }

  if (!GEMINI_API_KEY) {
    throw new Error("Add GROQ_API_KEY (free at console.groq.com) or GEMINI_API_KEY in Render → Environment.");
  }
  const modeRule = targetLang === "hinglish"
    ? "Output natural conversational spoken Hindi in Roman script mixed with everyday English."
    : targetLang === "simple-en"
      ? "Output short, simple everyday English."
      : `Output natural spoken translation in language code "${targetLang}".`;

  // Ultra-concise prompt + tight token budget for minimal live-call latency
  const prompt = audioBase64
    ? `Translate speech (${sourceLang}->${targetLang}). ${modeRule} Reply ONLY with the translation, or SILENCE if noise/empty.`
    : `Translate (${sourceLang}->${targetLang}). ${modeRule} Reply ONLY with translation:\n${textInput}`;

  const parts = [];
  if (audioBase64) {
    parts.push({ inlineData: { mimeType: "audio/wav", data: audioBase64 } });
  }
  parts.push({ text: prompt });

  const buildBody = (withThinkingZero) => {
    const generationConfig = {
      maxOutputTokens: 90,
      temperature: 0.1
    };
    if (withThinkingZero) {
      generationConfig.thinkingConfig = { thinkingBudget: 0 };
    }
    return {
      contents: [{ parts }],
      generationConfig
    };
  };

  const now = Date.now();
  const candidates = [];
  if (cachedGeminiModel && (rateLimitedModels.get(cachedGeminiModel) || 0) <= now) {
    candidates.push(cachedGeminiModel);
  }
  for (const m of PREFERRED_GEMINI_MODELS) {
    if (!candidates.includes(m) && (rateLimitedModels.get(m) || 0) <= now) {
      candidates.push(m);
    }
  }
  if (candidates.length === 0 || !cachedGeminiModel) {
    const discovered = await discoverFlashModels();
    for (const m of discovered) {
      if (!candidates.includes(m) && (rateLimitedModels.get(m) || 0) <= now) {
        candidates.push(m);
      }
    }
  }
  // If every model was marked rate-limited, try preferred list once more before reporting clean quota error
  if (candidates.length === 0) {
    candidates.push(...PREFERRED_GEMINI_MODELS);
  }

  let lastErr = null;
  let sawRateLimit = false;
  for (const model of candidates) {
    for (const tryZeroThinking of (cachedSupportsThinkingZero ? [true, false] : [false])) {
      const resp = await fetch(`https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-goog-api-key": GEMINI_API_KEY
        },
        body: JSON.stringify(buildBody(tryZeroThinking))
      });
      if (resp.ok) {
        const json = await resp.json();
        const rawText = (json?.candidates?.[0]?.content?.parts || [])
          .filter((p) => !p.thought && typeof p.text === "string")
          .map((p) => p.text)
          .join(" ")
          .trim();
        cachedGeminiModel = model;
        cachedSupportsThinkingZero = tryZeroThinking;
        const cleaned = rawText.replace(/^["'`]+|["'`]+$/g, "").trim();
        const upper = cleaned.toUpperCase();
        if (!cleaned || upper === "SILENCE" || upper === "[SILENCE]" || upper === "(SILENCE)" || cleaned === ".") {
          return { transcript: "", translatedText: "" };
        }
        return {
          transcript: textInput ? String(textInput).trim() : "",
          translatedText: cleaned
        };
      }
      const errText = await resp.text();
      lastErr = new Error(errText);
      if (resp.status === 401 || resp.status === 403) {
        throw new Error("Invalid GEMINI_API_KEY on server. Update it in Render Environment.");
      }
      if (resp.status === 429) {
        sawRateLimit = true;
        rateLimitedModels.set(model, Date.now() + 5 * 60 * 1000);
        if (cachedGeminiModel === model) cachedGeminiModel = null;
        console.warn("[Gemini] Quota 429 on", model, "— rotating to next model");
        break;
      }
      if (resp.status === 400 && tryZeroThinking && errText.toLowerCase().includes("thinking")) {
        continue;
      }
      break;
    }
  }
  if (sawRateLimit) {
    throw new Error("Free Gemini daily quota reached on this API key. Add billing or switch to a fresh Gemini API key in Render → Environment.");
  }
  throw lastErr || new Error("Gemini translation failed.");
}

// MARK: - Pure JS G.711 mu-law <-> PCM16 WAV helpers for Twilio Media Streams

function mulawByteToPcm16(uVal) {
  let u = (~uVal) & 0xff;
  const sign = u & 0x80;
  const exponent = (u >> 4) & 0x07;
  const mantissa = u & 0x0f;
  let sample = ((mantissa << 3) + 0x84) << exponent;
  sample -= 0x84;
  return sign ? -sample : sample;
}

function mulawBuffersToWav8kBase64(buffers) {
  const combined = Buffer.concat(buffers);
  const sampleCount8k = combined.length;
  const pcm8k = Buffer.alloc(sampleCount8k * 2); // native 8kHz mono PCM16 (half the size of 16kHz -> faster Gemini)
  for (let i = 0; i < sampleCount8k; i++) {
    pcm8k.writeInt16LE(mulawByteToPcm16(combined[i]), i * 2);
  }
  const header = Buffer.alloc(44);
  header.write("RIFF", 0);
  header.writeUInt32LE(36 + pcm8k.length, 4);
  header.write("WAVE", 8);
  header.write("fmt ", 12);
  header.writeUInt32LE(16, 16);
  header.writeUInt16LE(1, 20);
  header.writeUInt16LE(1, 22);
  header.writeUInt32LE(8000, 24);
  header.writeUInt32LE(16000, 28);
  header.writeUInt16LE(2, 32);
  header.writeUInt16LE(16, 34);
  header.write("data", 36);
  header.writeUInt32LE(pcm8k.length, 40);
  return Buffer.concat([header, pcm8k]).toString("base64");
}

function computeMulawRms(buf) {
  if (!buf || buf.length === 0) return 0;
  let sumSq = 0;
  for (let i = 0; i < buf.length; i++) {
    const s = mulawByteToPcm16(buf[i]) / 32768;
    sumSq += s * s;
  }
  return Math.sqrt(sumSq / buf.length);
}

async function speakIntoTwilioCall(room, translatedText, targetLang, publicBaseUrl) {
  if (!room.twilioCallSid || !TWILIO_ACCOUNT_SID || !TWILIO_AUTH_TOKEN) return;
  const base = normalizeHttpsUrl(publicBaseUrl || process.env.PUBLIC_BASE_URL || "");
  if (!base) return;
  const sayLang = TWILIO_SAY_LANG[targetLang] || "en-US";
  room.pendingSay = { text: translatedText, lang: sayLang };
  const secretParam = room.webhookSecret ? `&s=${encodeURIComponent(room.webhookSecret)}` : "";
  const speakUrl = `${base}/api/twilio/speak?roomId=${encodeURIComponent(room.roomId)}${secretParam}&t=${Date.now()}`;

  const auth = Buffer.from(`${TWILIO_ACCOUNT_SID}:${TWILIO_AUTH_TOKEN}`).toString("base64");
  const params = new URLSearchParams({ Url: speakUrl });
  await fetch(`https://api.twilio.com/2010-04-01/Accounts/${encodeURIComponent(TWILIO_ACCOUNT_SID)}/Calls/${encodeURIComponent(room.twilioCallSid)}.json`, {
    method: "POST",
    headers: {
      Authorization: `Basic ${auth}`,
      "Content-Type": "application/x-www-form-urlencoded"
    },
    body: params.toString()
  });
}

// MARK: - Server-Side TTS Helper (MP3 bytes so Desktop & Chrome Extension can route via setSinkId into Virtual Mic/Headphones)

const TTS_LANG_MAP = {
  auto: "en",
  en: "en",
  "simple-en": "en",
  hi: "hi",
  hinglish: "hi",
  es: "es", fr: "fr", de: "de", ja: "ja", ko: "ko",
  zh: "zh-CN", ar: "ar", pt: "pt", it: "it", ru: "ru",
  tr: "tr", nl: "nl", pl: "pl", sv: "sv", vi: "vi",
  th: "th", id: "id", uk: "uk", el: "el", he: "iw",
  bn: "bn", ta: "ta", ur: "ur", sw: "sw"
};

function splitTtsChunks(text, maxLen = 175) {
  const cleaned = String(text || "").replace(/\s+/g, " ").trim();
  if (!cleaned) return [];
  const chunks = [];
  let rest = cleaned;
  while (rest.length > maxLen) {
    let idx = rest.lastIndexOf(" ", maxLen);
    if (idx < 40) idx = maxLen;
    chunks.push(rest.slice(0, idx).trim());
    rest = rest.slice(idx).trim();
  }
  if (rest) chunks.push(rest);
  return chunks.slice(0, 4);
}

async function synthesizeTtsMp3Buffer(text, targetLang) {
  const tl = TTS_LANG_MAP[sanitizeLang(targetLang, "en")] || "en";
  const chunks = splitTtsChunks(text, 175);
  if (chunks.length === 0) return null;

  const buffers = [];
  for (const chunk of chunks) {
    const url = `https://translate.google.com/translate_tts?ie=UTF-8&client=tw-ob&tl=${encodeURIComponent(tl)}&q=${encodeURIComponent(chunk)}`;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 5000);
    try {
      const resp = await fetch(url, {
        signal: controller.signal,
        headers: {
          "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
          Referer: "https://translate.google.com/"
        }
      });
      if (!resp.ok) return null;
      const arrBuf = await resp.arrayBuffer();
      if (arrBuf.byteLength > 0) {
        buffers.push(Buffer.from(arrBuf));
      }
    } catch {
      return null;
    } finally {
      clearTimeout(timer);
    }
  }
  return buffers.length > 0 ? Buffer.concat(buffers) : null;
}

// MARK: - HTTP Routes

app.get("/", (_req, res) => {
  res.sendFile(path.join(__dirname, "public", "desktop.html"));
});

app.get("/desktop", (_req, res) => {
  res.sendFile(path.join(__dirname, "public", "desktop.html"));
});

app.get("/api/health", (_req, res) => {
  const aiReady = Boolean(GROQ_API_KEY || GEMINI_API_KEY);
  res.json({
    ok: true,
    groqConfigured: Boolean(GROQ_API_KEY),
    geminiConfigured: aiReady,
    aiProvider: GROQ_API_KEY ? "groq" : (GEMINI_API_KEY ? "gemini" : "none"),
    twilioConfigured: Boolean(TWILIO_ACCOUNT_SID && TWILIO_AUTH_TOKEN && TWILIO_PHONE_NUMBER),
    desktopSupported: true
  });
});

// Quick diagnostic endpoint to verify Groq Chat + Whisper live on Render
app.get("/api/test-groq", async (_req, res) => {
  if (!GROQ_API_KEY) {
    return res.status(400).json({ ok: false, error: "GROQ_API_KEY is not set in Render Environment." });
  }
  try {
    const discovered = await discoverGroqModels(true);
    const t0 = Date.now();
    const out = await translateTextWithGroq("Hello, how are you?", "en", "hi");
    res.json({
      ok: true,
      latencyMs: Date.now() - t0,
      chatModel: cachedGroqChatModel,
      whisperModels: discovered.whisper,
      sampleTranslation: out
    });
  } catch (err) {
    res.status(500).json({
      ok: false,
      discoveredChatModels: groqModelsCache.chat,
      discoveredWhisperModels: groqModelsCache.whisper,
      error: err?.message || String(err)
    });
  }
});

// Real-time Speech/Text Translation + Optional MP3 TTS (used by Desktop Virtual Mic Bridge & Chrome Extension)
app.post("/api/translate", requireAccessToken, async (req, res) => {
  try {
    const audioBase64 = typeof req.body?.audioBase64 === "string" ? req.body.audioBase64 : null;
    const textInput = typeof req.body?.textInput === "string" ? req.body.textInput.slice(0, 1200) : null;
    if (!audioBase64 && !textInput) {
      return res.status(400).json({ error: "Provide audioBase64 or textInput." });
    }
    const sourceLang = sanitizeLang(req.body?.sourceLang, "auto");
    const targetLang = sanitizeLang(req.body?.targetLang, "en");
    const includeTts = req.body?.includeTts !== false;

    const result = await translateWithGemini({
      audioBase64,
      textInput,
      sourceLang,
      targetLang
    });

    if (!result.translatedText) {
      return res.json({ transcript: "", translatedText: "", ttsAudioBase64: null, ttsMimeType: null });
    }

    let ttsAudioBase64 = null;
    if (includeTts) {
      const mp3Buf = await synthesizeTtsMp3Buffer(result.translatedText, targetLang);
      if (mp3Buf) {
        ttsAudioBase64 = mp3Buf.toString("base64");
      }
    }

    res.json({
      transcript: result.transcript || "",
      translatedText: result.translatedText,
      ttsAudioBase64,
      ttsMimeType: ttsAudioBase64 ? "audio/mpeg" : null,
      sourceLang,
      targetLang
    });
  } catch (err) {
    res.status(500).json({ error: err?.message || "Translation failed." });
  }
});

// Standalone MP3 TTS endpoint for Desktop/Chrome Extension audio routing via setSinkId
app.post("/api/tts", requireAccessToken, async (req, res) => {
  try {
    const text = String(req.body?.text || "").trim().slice(0, 600);
    const lang = sanitizeLang(req.body?.lang, "en");
    if (!text) return res.status(400).json({ error: "Missing text." });
    const mp3Buf = await synthesizeTtsMp3Buffer(text, lang);
    if (!mp3Buf) {
      return res.status(502).json({ error: "TTS audio unavailable right now." });
    }
    res.setHeader("Content-Type", "audio/mpeg");
    res.send(mp3Buf);
  } catch (err) {
    res.status(500).json({ error: err?.message || "TTS failed." });
  }
});

// Option 2: Create a Free Internet Link Call Room
app.post("/api/calls/room", requireAccessToken, (req, res) => {
  const hostLang = sanitizeLang(req.body?.hostLang, "hi");
  const guestLang = sanitizeLang(req.body?.guestLang, "en");
  const roomId = crypto.randomBytes(6).toString("hex");
  const baseUrl = getPublicBaseUrl(req);
  rooms.set(roomId, {
    roomId,
    hostLang,
    guestLang,
    publicBaseUrl: baseUrl,
    hostWs: null,
    guestWs: null,
    twilioWs: null,
    twilioStreamSid: null,
    twilioCallSid: null,
    createdAt: Date.now()
  });
  const joinUrl = `${baseUrl}/join/${roomId}?hostLang=${encodeURIComponent(hostLang)}&guestLang=${encodeURIComponent(guestLang)}`;
  res.json({ roomId, joinUrl, hostLang, guestLang });
});

// Serve Zero-Install Browser Guest Call Page
app.get("/join/:roomId", (req, res) => {
  if (!isValidRoomId(req.params.roomId)) {
    return res.status(400).send("Invalid Parlance call link.");
  }
  res.sendFile(path.join(__dirname, "public", "join.html"));
});

// Option 1: Start a Real Outgoing Phone Call via Twilio Programmable Voice
app.post("/api/calls/outbound", requireAccessToken, async (req, res) => {
  try {
    if (!TWILIO_ACCOUNT_SID || !TWILIO_AUTH_TOKEN || !TWILIO_PHONE_NUMBER) {
      return res.status(400).json({
        error: "Twilio is not configured on the Call Bridge server. Set TWILIO_ACCOUNT_SID, TWILIO_AUTH_TOKEN, and TWILIO_PHONE_NUMBER."
      });
    }
    const toNumber = String(req.body?.to || "").trim();
    if (!isValidE164(toNumber)) {
      return res.status(400).json({ error: "Enter a valid phone number with country code (e.g. +919876543210)." });
    }
    const hostLang = sanitizeLang(req.body?.hostLang, "hi");
    const guestLang = sanitizeLang(req.body?.guestLang, "en");
    const roomId = crypto.randomBytes(6).toString("hex");
    const webhookSecret = crypto.randomBytes(16).toString("hex");
    const baseUrl = getPublicBaseUrl(req);

    rooms.set(roomId, {
      roomId,
      webhookSecret,
      hostLang,
      guestLang,
      publicBaseUrl: baseUrl,
      hostWs: null,
      guestWs: null,
      twilioWs: null,
      twilioStreamSid: null,
      twilioCallSid: null,
      createdAt: Date.now()
    });

    const twimlUrl = `${baseUrl}/api/twilio/twiml?roomId=${encodeURIComponent(roomId)}&s=${encodeURIComponent(webhookSecret)}`;
    const auth = Buffer.from(`${TWILIO_ACCOUNT_SID}:${TWILIO_AUTH_TOKEN}`).toString("base64");
    const form = new URLSearchParams({
      To: toNumber,
      From: TWILIO_PHONE_NUMBER,
      Url: twimlUrl
    });

    const twilioResp = await fetch(
      `https://api.twilio.com/2010-04-01/Accounts/${encodeURIComponent(TWILIO_ACCOUNT_SID)}/Calls.json`,
      {
        method: "POST",
        headers: {
          Authorization: `Basic ${auth}`,
          "Content-Type": "application/x-www-form-urlencoded"
        },
        body: form.toString()
      }
    );

    const twilioJson = await twilioResp.json();
    if (!twilioResp.ok) {
      rooms.delete(roomId);
      let errMsg = twilioJson?.message || "Twilio call failed.";
      if (errMsg.toLowerCase().includes("limited parameter") || errMsg.toLowerCase().includes("disallowed parameter")) {
        errMsg = "Twilio Free Trial restricts custom live-translation calls. Click 'Upgrade' in Twilio Console to unlock real phone calls, or switch to Free Link Call (100% free).";
      }
      return res.status(twilioResp.status).json({ error: errMsg });
    }

    const room = rooms.get(roomId);
    if (room) room.twilioCallSid = twilioJson.sid;

    res.json({
      roomId,
      callSid: twilioJson.sid,
      status: twilioJson.status || "queued",
      hostLang,
      guestLang
    });
  } catch (err) {
    res.status(500).json({ error: err?.message || "Outbound call failed." });
  }
});

app.post("/api/calls/hangup", requireAccessToken, async (req, res) => {
  const roomId = String(req.body?.roomId || "");
  if (!isValidRoomId(roomId)) return res.status(400).json({ error: "Invalid roomId" });
  const room = rooms.get(roomId);
  if (room?.twilioCallSid && TWILIO_ACCOUNT_SID && TWILIO_AUTH_TOKEN) {
    const auth = Buffer.from(`${TWILIO_ACCOUNT_SID}:${TWILIO_AUTH_TOKEN}`).toString("base64");
    await fetch(
      `https://api.twilio.com/2010-04-01/Accounts/${encodeURIComponent(TWILIO_ACCOUNT_SID)}/Calls/${encodeURIComponent(room.twilioCallSid)}.json`,
      {
        method: "POST",
        headers: {
          Authorization: `Basic ${auth}`,
          "Content-Type": "application/x-www-form-urlencoded"
        },
        body: new URLSearchParams({ Status: "completed" }).toString()
      }
    ).catch(() => {});
  }
  rooms.delete(roomId);
  res.json({ ok: true });
});

function buildGatherFallbackXml(baseUrl, roomId, room, guestLang) {
  const gatherLang = TWILIO_SAY_LANG[guestLang] || "en-US";
  const secretParam = room?.webhookSecret ? `&s=${encodeURIComponent(room.webhookSecret)}` : "";
  const gatherUrl = `${baseUrl}/api/twilio/gather?roomId=${encodeURIComponent(roomId)}${secretParam}`;
  return `<Gather input="speech" speechTimeout="auto" timeout="6" language="${escapeXml(gatherLang)}" action="${escapeXml(gatherUrl)}" method="POST" />` +
    `<Redirect method="POST">${escapeXml(gatherUrl)}</Redirect>`;
}

app.all("/api/twilio/twiml", (req, res) => {
  const roomId = String(req.query.roomId || "");
  if (!isValidRoomId(roomId)) {
    return res.status(400).type("text/xml").send("<Response><Hangup/></Response>");
  }
  const room = rooms.get(roomId);
  if (!verifyTwilioRequest(req, room)) {
    return res.status(403).send("Invalid Twilio signature");
  }
  if (room && req.body?.CallSid) {
    room.twilioCallSid = String(req.body.CallSid);
  }
  if (room) {
    sendJson(room.hostWs, { type: "peer_joined", role: "phone" });
  }
  const hostLang = room?.hostLang || sanitizeLang(req.query.hostLang, "hi");
  const guestLang = room?.guestLang || sanitizeLang(req.query.guestLang, "en");
  const baseUrl = getPublicBaseUrl(req);
  const wsBase = toWebSocketBase(baseUrl);
  // Twilio Media Streams requires a clean wss:// URL with no query parameters (use <Parameter> tags instead)
  const streamUrl = `${wsBase}/ws/twilio-media/${roomId}`;
  console.log("[Twilio] TwiML connected for room", roomId, "stream:", streamUrl);
  const xml = `<?xml version="1.0" encoding="UTF-8"?>` +
    `<Response>` +
    `<Say>Connected.</Say>` +
    `<Connect><Stream url="${escapeXml(streamUrl)}">` +
    `<Parameter name="hostLang" value="${escapeXml(hostLang)}" />` +
    `<Parameter name="guestLang" value="${escapeXml(guestLang)}" />` +
    `</Stream></Connect>` +
    buildGatherFallbackXml(baseUrl, roomId, room, guestLang) +
    `</Response>`;
  res.type("text/xml").send(xml);
});

app.all("/api/twilio/speak", (req, res) => {
  const roomId = String(req.query.roomId || "");
  if (!isValidRoomId(roomId)) {
    return res.status(400).type("text/xml").send("<Response><Hangup/></Response>");
  }
  const room = rooms.get(roomId);
  if (!verifyTwilioRequest(req, room)) {
    return res.status(403).send("Invalid Twilio signature");
  }
  const hostLang = room?.hostLang || "hi";
  const guestLang = room?.guestLang || "en";
  const baseUrl = getPublicBaseUrl(req);
  const wsBase = toWebSocketBase(baseUrl);
  const streamUrl = `${wsBase}/ws/twilio-media/${roomId}`;
  const pending = room?.pendingSay;
  if (room) room.pendingSay = null;

  const sayTag = pending?.text
    ? `<Say language="${escapeXml(pending.lang || "en-US")}">${escapeXml(pending.text)}</Say>`
    : "";
  const xml = `<?xml version="1.0" encoding="UTF-8"?>` +
    `<Response>` +
    sayTag +
    `<Connect><Stream url="${escapeXml(streamUrl)}">` +
    `<Parameter name="hostLang" value="${escapeXml(hostLang)}" />` +
    `<Parameter name="guestLang" value="${escapeXml(guestLang)}" />` +
    `</Stream></Connect>` +
    buildGatherFallbackXml(baseUrl, roomId, room, guestLang) +
    `</Response>`;
  res.type("text/xml").send(xml);
});

app.all("/api/twilio/gather", async (req, res) => {
  const roomId = String(req.query.roomId || "");
  if (!isValidRoomId(roomId)) {
    return res.status(400).type("text/xml").send("<Response><Hangup/></Response>");
  }
  const room = rooms.get(roomId);
  if (!verifyTwilioRequest(req, room)) {
    return res.status(403).send("Invalid Twilio signature");
  }
  if (!room) {
    return res.type("text/xml").send("<Response><Hangup/></Response>");
  }
  if (req.body?.CallSid) {
    room.twilioCallSid = String(req.body.CallSid);
  }
  sendJson(room.hostWs, { type: "peer_joined", role: "phone" });

  const speechText = String(req.body?.SpeechResult || "").trim();
  if (speechText) {
    try {
      const result = await translateWithGemini({
        audioBase64: null,
        textInput: speechText,
        sourceLang: room.guestLang,
        targetLang: room.hostLang
      });
      if (result.translatedText) {
        sendJson(room.hostWs, {
          type: "turn",
          speaker: "phone",
          originalText: speechText,
          translatedText: result.translatedText,
          sourceLang: room.guestLang,
          targetLang: room.hostLang
        });
      }
    } catch (err) {
      sendJson(room.hostWs, { type: "error", message: err?.message || "Translation failed" });
    }
  }

  const pending = room.pendingSay;
  room.pendingSay = null;
  const sayTag = pending?.text
    ? `<Say language="${escapeXml(pending.lang || "en-US")}">${escapeXml(pending.text)}</Say>`
    : "";
  const baseUrl = getPublicBaseUrl(req);
  const xml = `<?xml version="1.0" encoding="UTF-8"?>` +
    `<Response>` +
    sayTag +
    buildGatherFallbackXml(baseUrl, roomId, room, room.guestLang) +
    `</Response>`;
  res.type("text/xml").send(xml);
});

// MARK: - WebSockets for Rooms & Twilio Media Streams

const server = http.createServer(app);
const wss = new WebSocketServer({ noServer: true });

server.on("upgrade", (req, socket, head) => {
  const urlObj = new URL(req.url, `http://${req.headers.host}`);
  const roomMatch = urlObj.pathname.match(/^\/ws\/room\/([a-f0-9]{12})$/i);
  const twilioMatch = urlObj.pathname.match(/^\/ws\/twilio-media\/([a-f0-9]{12})$/i);

  if (!roomMatch && !twilioMatch) {
    socket.destroy();
    return;
  }

  wss.handleUpgrade(req, socket, head, (ws) => {
    if (roomMatch) {
      handleRoomSocket(ws, roomMatch[1].toLowerCase(), urlObj.searchParams);
    } else if (twilioMatch) {
      handleTwilioMediaSocket(ws, twilioMatch[1].toLowerCase(), urlObj.searchParams);
    }
  });
});

function sendJson(ws, obj) {
  if (ws && ws.readyState === 1) {
    ws.send(JSON.stringify(obj));
  }
}

function handleRoomSocket(ws, roomId, params) {
  const role = params.get("role") === "guest" ? "guest" : "host";
  const paramMyLang = params.get("myLang");
  const paramPeerLang = params.get("peerLang");
  const inferredHostLang = role === "host"
    ? sanitizeLang(paramMyLang, "hi")
    : sanitizeLang(paramPeerLang, "hi");
  const inferredGuestLang = role === "host"
    ? sanitizeLang(paramPeerLang, "en")
    : sanitizeLang(paramMyLang, "en");

  let room = rooms.get(roomId);
  if (!room) {
    room = {
      roomId,
      hostLang: inferredHostLang,
      guestLang: inferredGuestLang,
      publicBaseUrl: (process.env.PUBLIC_BASE_URL || "").trim().replace(/\/+$/, ""),
      hostWs: null,
      guestWs: null,
      twilioWs: null,
      twilioStreamSid: null,
      twilioCallSid: null,
      createdAt: Date.now()
    };
    rooms.set(roomId, room);
  }

  if (role === "host") {
    if (paramMyLang) room.hostLang = sanitizeLang(paramMyLang, room.hostLang);
    if (paramPeerLang) room.guestLang = sanitizeLang(paramPeerLang, room.guestLang);
    room.hostWs = ws;
  } else {
    if (paramMyLang) room.guestLang = sanitizeLang(paramMyLang, room.guestLang);
    if (paramPeerLang) room.hostLang = sanitizeLang(paramPeerLang, room.hostLang);
    room.guestWs = ws;
  }

  sendJson(ws, { type: "ready", roomId, role, hostLang: room.hostLang, guestLang: room.guestLang });

  // Notify both sides if both are now connected (handles host returning from WhatsApp share)
  if (room.hostWs && room.hostWs.readyState === 1 && room.guestWs && room.guestWs.readyState === 1) {
    sendJson(room.hostWs, { type: "peer_joined", role: "guest" });
    sendJson(room.guestWs, { type: "peer_joined", role: "host" });
  } else if (role === "host" && room.twilioWs && room.twilioWs.readyState === 1) {
    sendJson(room.hostWs, { type: "peer_joined", role: "phone" });
  }

  const pingInterval = setInterval(() => {
    if (ws.readyState === 1) {
      try { ws.ping(); } catch {}
    }
  }, 20000);

  ws.on("message", async (raw) => {
    try {
      const msg = JSON.parse(raw.toString());
      if (msg.type === "ping") {
        sendJson(ws, { type: "pong" });
        return;
      }
      if (msg.type !== "audio" && msg.type !== "text") return;

      const sourceLang = role === "host" ? room.hostLang : room.guestLang;
      const targetLang = role === "host" ? room.guestLang : room.hostLang;

      const result = await translateWithGemini({
        audioBase64: msg.type === "audio" ? msg.audioBase64 : null,
        textInput: msg.type === "text" ? msg.text : null,
        sourceLang,
        targetLang
      });

      if (!result.translatedText) return;

      const payload = {
        type: "turn",
        speaker: role,
        originalText: result.transcript,
        translatedText: result.translatedText,
        sourceLang,
        targetLang
      };

      console.log(`[Room ${roomId}] ${role} (${sourceLang}->${targetLang}): "${result.transcript}" => "${result.translatedText}"`);

      // Send immediately to Host iPhone (speaks via native AVSpeechSynthesizer with zero extra delay)
      sendJson(room.hostWs, payload);

      // For Guest browser, race fast MP3 TTS against 1200ms cap so Guest NEVER stalls waiting for TTS
      if (room.guestWs && room.guestWs.readyState === 1) {
        if (role !== "guest") {
          const mp3Buf = await Promise.race([
            synthesizeTtsMp3Buffer(result.translatedText, targetLang),
            new Promise((resolve) => setTimeout(() => resolve(null), 1200))
          ]);
          sendJson(room.guestWs, {
            ...payload,
            ttsAudioBase64: mp3Buf ? mp3Buf.toString("base64") : null
          });
        } else {
          sendJson(room.guestWs, payload);
        }
      }

      // If this room is bridged to a real Twilio phone call and Host spoke -> speak translated audio into the phone call!
      if (role === "host" && room.twilioCallSid) {
        await speakIntoTwilioCall(room, result.translatedText, targetLang, room.publicBaseUrl);
      }
    } catch (err) {
      sendJson(ws, { type: "error", message: err?.message || "Translation failed" });
    }
  });

  ws.on("close", () => {
    clearInterval(pingInterval);
    if (role === "host" && room.hostWs === ws) {
      room.hostWs = null;
      sendJson(room.guestWs, { type: "peer_left", role: "host" });
    }
    if (role === "guest" && room.guestWs === ws) {
      room.guestWs = null;
      sendJson(room.hostWs, { type: "peer_left", role: "guest" });
    }
  });
}

function handleTwilioMediaSocket(ws, roomId, params) {
  let room = rooms.get(roomId);
  if (!room) {
    room = {
      roomId,
      hostLang: sanitizeLang(params?.get("hostLang"), "hi"),
      guestLang: sanitizeLang(params?.get("guestLang"), "en"),
      publicBaseUrl: normalizeHttpsUrl(process.env.PUBLIC_BASE_URL || ""),
      hostWs: null,
      guestWs: null,
      twilioWs: null,
      twilioStreamSid: null,
      twilioCallSid: null,
      createdAt: Date.now()
    };
    rooms.set(roomId, room);
  }
  room.twilioWs = ws;
  sendJson(room.hostWs, { type: "peer_joined", role: "phone" });

  const pingInterval = setInterval(() => {
    if (ws.readyState === 1) {
      try { ws.ping(); } catch {}
    }
  }, 20000);

  let vadBuffers = [];
  let speaking = false;
  let speechFrames = 0;
  let silenceFrames = 0;

  async function flushTwilioVad() {
    const audioBuffers = vadBuffers;
    const valid = speechFrames >= 5;
    vadBuffers = [];
    speaking = false;
    speechFrames = 0;
    silenceFrames = 0;
    if (!valid || audioBuffers.length === 0) return;

    const wavBase64 = mulawBuffersToWav8kBase64(audioBuffers);
    const result = await translateWithGemini({
      audioBase64: wavBase64,
      textInput: null,
      sourceLang: room.guestLang,
      targetLang: room.hostLang
    });
    if (result.translatedText) {
      sendJson(room.hostWs, {
        type: "turn",
        speaker: "phone",
        originalText: result.transcript,
        translatedText: result.translatedText,
        sourceLang: room.guestLang,
        targetLang: room.hostLang
      });
    }
  }

  ws.on("message", async (raw) => {
    try {
      const msg = JSON.parse(raw.toString());
      if (msg.event === "start") {
        room.twilioStreamSid = msg.start?.streamSid || null;
        if (msg.start?.callSid) room.twilioCallSid = msg.start.callSid;
        const cp = msg.start?.customParameters || {};
        if (cp.hostLang) room.hostLang = sanitizeLang(cp.hostLang, room.hostLang);
        if (cp.guestLang) room.guestLang = sanitizeLang(cp.guestLang, room.guestLang);
      } else if (msg.event === "media" && msg.media?.payload) {
        const chunk = Buffer.from(msg.media.payload, "base64");
        const rms = computeMulawRms(chunk);
        if (rms > 0.025) {
          speaking = true;
          speechFrames += 1;
          silenceFrames = 0;
          vadBuffers.push(chunk);
          // Flush continuous speech every ~3s (150 x 20ms frames) for low latency
          if (vadBuffers.length >= 150) {
            await flushTwilioVad();
          }
        } else if (speaking) {
          vadBuffers.push(chunk);
          silenceFrames += 1;
          // ~360ms silence (18 x 20ms) triggers fast translation
          if (silenceFrames >= 18 || vadBuffers.length >= 150) {
            await flushTwilioVad();
          }
        }
      } else if (msg.event === "stop") {
        sendJson(room.hostWs, { type: "peer_left", role: "phone" });
      }
    } catch (_) {}
  });

  ws.on("close", () => {
    clearInterval(pingInterval);
    if (room.twilioWs === ws) room.twilioWs = null;
  });
}

// Cleanup stale rooms every 30 minutes
setInterval(() => {
  const cutoff = Date.now() - 2 * 60 * 60 * 1000;
  for (const [id, r] of rooms.entries()) {
    if (r.createdAt < cutoff && !r.hostWs && !r.guestWs && !r.twilioWs) {
      rooms.delete(id);
    }
  }
}, 30 * 60 * 1000);

server.listen(PORT, () => {
  console.log(`Parlance Call Bridge listening on port ${PORT}`);
});
