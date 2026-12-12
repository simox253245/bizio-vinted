import express from "express";
import helmet from "helmet";
import rateLimit from "express-rate-limit";
import crypto from "node:crypto";

const app = express();
app.set("trust proxy", 1);
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "20mb" }));
app.use(rateLimit({ windowMs: 60_000, max: 30, standardHeaders: true, legacyHeaders: false }));

const KEY = process.env.GEMINI_API_KEY;
const SUPABASE_URL = (process.env.SUPABASE_URL || "").replace(/\/$/, "");
const SUPABASE_SECRET = process.env.SUPABASE_SERVICE_ROLE_KEY;
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD;
const SESSION_SECRET = SUPABASE_SECRET;
const IMAGE_MODEL = process.env.GEMINI_IMAGE_MODEL || "gemini-3.1-flash-image";
const TEXT_MODEL = process.env.GEMINI_TEXT_MODEL || "gemini-3-flash-preview";
const COOKIE = "vsa_session";

function sign(value) {
  const payload = Buffer.from(value).toString("base64url");
  const sig = crypto.createHmac("sha256", SESSION_SECRET).update(payload).digest("base64url");
  return payload + "." + sig;
}
function unsign(token) {
  if (!token || !SESSION_SECRET) return null;
  const [payload, sig] = token.split(".");
  if (!payload || !sig) return null;
  const expected = crypto.createHmac("sha256", SESSION_SECRET).update(payload).digest();
  let actual;
  try { actual = Buffer.from(sig, "base64url"); } catch { return null; }
  if (actual.length !== expected.length || !crypto.timingSafeEqual(actual, expected)) return null;
  try {
    const data = JSON.parse(Buffer.from(payload, "base64url").toString("utf8"));
    if (!data.exp || data.exp < Date.now()) return null;
    return data;
  } catch { return null; }
}
function setSession(res, data) {
  res.cookie(COOKIE, sign(JSON.stringify(data)), {
    httpOnly: true, secure: process.env.NODE_ENV === "production",
    sameSite: "lax", path: "/", maxAge: Math.max(0, data.exp - Date.now())
  });
}
function clearSession(res) {
  res.clearCookie(COOKIE, { httpOnly: true, secure: process.env.NODE_ENV === "production", sameSite: "lax", path: "/" });
}
function getSession(req) {
  const raw = req.headers.cookie || "";
  const item = raw.split(";").map(x => x.trim()).find(x => x.startsWith(COOKIE + "="));
  return item ? unsign(decodeURIComponent(item.slice(COOKIE.length + 1))) : null;
}
async function db(path, options = {}) {
  if (!SUPABASE_URL || !SUPABASE_SECRET) throw new Error("Supabase non configurato in Vercel.");
  const response = await fetch(SUPABASE_URL + "/rest/v1/" + path, {
    ...options,
    headers: {
      apikey: SUPABASE_SECRET,
      Authorization: "Bearer " + SUPABASE_SECRET,
      "Content-Type": "application/json",
      ...(options.headers || {})
    }
  });
  const body = await response.text();
  if (!response.ok) throw new Error("Errore database (" + response.status + "): " + body.slice(0, 300));
  return body ? JSON.parse(body) : null;
}
function requireSetup(req, res, next) {
  if (!SUPABASE_URL || !SUPABASE_SECRET || !SESSION_SECRET) return res.status(503).json({ error: "Database licenze non configurato." });
  next();
}
function requireAdmin(req, res, next) {
  const session = getSession(req);
  if (!session || session.role !== "admin") return res.status(401).json({ error: "Accesso amministratore richiesto." });
  next();
}
async function requireLicense(req, res, next) {
  try {
    const session = getSession(req);
    if (!session || session.role !== "license" || !session.id) return res.status(401).json({ error: "Inserisci una chiave licenza valida per continuare." });
    const rows = await db("licenses?id=eq." + encodeURIComponent(session.id) + "&select=id,plan,status,expires_at");
    const license = rows?.[0];
    if (!license || license.status !== "active" || (license.expires_at && new Date(license.expires_at).getTime() <= Date.now())) {
      clearSession(res);
      return res.status(403).json({ error: "Licenza scaduta o revocata. Contatta l'assistenza." });
    }
    req.license = license;
    next();
  } catch (e) { res.status(503).json({ error: e.message }); }
}

app.get("/api/health", (_req, res) => res.json({
  ok: true, configured: Boolean(KEY),
  licensingConfigured: Boolean(SUPABASE_URL && SUPABASE_SECRET && ADMIN_PASSWORD)
}));

app.post("/api/license/validate", requireSetup, async (req, res) => {
  try {
    const key = String(req.body?.key || "").trim().toUpperCase();
    if (!/^VSAI-[A-F0-9-]{20,}$/.test(key)) return res.status(400).json({ error: "Inserisci una chiave licenza valida." });
    const hash = crypto.createHash("sha256").update(key).digest("hex");
    const rows = await db("licenses?key_hash=eq." + hash + "&select=id,plan,status,expires_at");
    const license = rows?.[0];
    if (!license || license.status !== "active" || (license.expires_at && new Date(license.expires_at).getTime() <= Date.now())) {
      return res.status(403).json({ error: "Chiave non valida, scaduta o revocata." });
    }
    await db("licenses?id=eq." + license.id, {
      method: "PATCH", headers: { Prefer: "return=minimal" },
      body: JSON.stringify({ activated_at: new Date().toISOString() })
    });
    setSession(res, { role: "license", id: license.id, exp: Date.now() + 12 * 60 * 60 * 1000 });
    res.json({ ok: true, plan: license.plan, expiresAt: license.expires_at });
  } catch (e) { res.status(503).json({ error: e.message }); }
});

app.post("/api/license/logout", (_req, res) => { clearSession(res); res.json({ ok: true }); });
app.get("/api/license/status", requireSetup, requireLicense, (req, res) => res.json({ ok: true, plan: req.license.plan, expiresAt: req.license.expires_at }));

app.post("/api/admin/login", requireSetup, (req, res) => {
  const supplied = String(req.body?.password || "");
  if (!ADMIN_PASSWORD || supplied.length !== ADMIN_PASSWORD.length ||
      !crypto.timingSafeEqual(Buffer.from(supplied), Buffer.from(ADMIN_PASSWORD))) {
    return res.status(401).json({ error: "Password non corretta." });
  }
  setSession(res, { role: "admin", exp: Date.now() + 8 * 60 * 60 * 1000 });
  res.json({ ok: true });
});
app.post("/api/admin/logout", (_req, res) => { clearSession(res); res.json({ ok: true }); });

app.get("/api/admin/licenses", requireSetup, requireAdmin, async (_req, res) => {
  try {
    const rows = await db("licenses?select=id,plan,status,customer_email,created_at,expires_at,activated_at,source_invoice_id,notes&order=created_at.desc&limit=200");
    res.json({ licenses: rows || [] });
  } catch (e) { res.status(503).json({ error: e.message }); }
});
app.post("/api/admin/licenses", requireSetup, requireAdmin, async (req, res) => {
  try {
    const plan = req.body?.plan;
    if (!["monthly", "annual", "lifetime"].includes(plan)) return res.status(400).json({ error: "Piano non valido." });
    const key = "VSAI-" + crypto.randomBytes(16).toString("hex").toUpperCase().match(/.{1,4}/g).join("-");
    const expires = plan === "lifetime" ? null : new Date(Date.now() + (plan === "monthly" ? 30 : 365) * 86400000).toISOString();
    const row = {
      key_hash: crypto.createHash("sha256").update(key).digest("hex"),
      plan, status: "active", customer_email: String(req.body?.customer_email || "").slice(0, 254) || null,
      expires_at: expires, notes: String(req.body?.notes || "").slice(0, 1000) || null
    };
    const created = await db("licenses?select=id,plan,status,customer_email,created_at,expires_at", {
      method: "POST", headers: { Prefer: "return=representation" }, body: JSON.stringify(row)
    });
    res.status(201).json({ license: created?.[0], key });
  } catch (e) { res.status(503).json({ error: e.message }); }
});
app.post("/api/admin/licenses/:id/revoke", requireSetup, requireAdmin, async (req, res) => {
  try {
    await db("licenses?id=eq." + encodeURIComponent(req.params.id), {
      method: "PATCH", headers: { Prefer: "return=minimal" }, body: JSON.stringify({ status: "revoked" })
    });
    res.json({ ok: true });
  } catch (e) { res.status(503).json({ error: e.message }); }
});
app.post("/api/admin/licenses/:id/renew", requireSetup, requireAdmin, async (req, res) => {
  try {
    const plan = req.body?.plan;
    if (!["monthly", "annual", "lifetime"].includes(plan)) return res.status(400).json({ error: "Piano non valido." });
    const expires = plan === "lifetime" ? null : new Date(Date.now() + (plan === "monthly" ? 30 : 365) * 86400000).toISOString();
    await db("licenses?id=eq." + encodeURIComponent(req.params.id), {
      method: "PATCH", headers: { Prefer: "return=minimal" },
      body: JSON.stringify({ plan, status: "active", expires_at: expires })
    });
    res.json({ ok: true, expiresAt: expires });
  } catch (e) { res.status(503).json({ error: e.message }); }
});

function validate(req, res, next) {
  const { imageBase64, mimeType } = req.body || {};
  if (!KEY) return res.status(503).json({ error: "Backend non configurato: manca GEMINI_API_KEY." });
  if (typeof imageBase64 !== "string" || imageBase64.length > 17_000_000) return res.status(400).json({ error: "Immagine mancante o troppo grande." });
  if (!["image/jpeg", "image/png", "image/webp"].includes(mimeType)) return res.status(400).json({ error: "Formato immagine non supportato." });
  next();
}
async function gemini(model, parts, generationConfig = {}) {
  const response = await fetch("https://generativelanguage.googleapis.com/v1beta/models/" + model + ":generateContent?key=" + encodeURIComponent(KEY), {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ contents: [{ role: "user", parts }], generationConfig })
  });
  const data = await response.json();
  if (!response.ok) throw new Error(data.error?.message || "Errore dal servizio AI (" + response.status + ")");
  return data;
}

app.post("/api/generate-image", requireSetup, requireLicense, validate, async (req, res) => {
  try {
    const { imageBase64, mimeType, angle, background } = req.body;
    const prompt = "Edit this real product photo for a resale marketplace listing. Preserve the exact product identity, geometry, color, logos, labels, patterns, material and condition. Do not invent, add, remove or redesign product details. Change only the surrounding scene and camera presentation. Camera angle: " + String(angle || "front view").slice(0, 300) + ". Background: " + String(background || "clean white studio").slice(0, 100) + ". Photorealistic professional catalog photography, realistic contact shadows. Return one edited image.";
    const data = await gemini(IMAGE_MODEL, [{ text: prompt }, { inline_data: { mime_type: mimeType, data: imageBase64 } }], { responseModalities: ["IMAGE", "TEXT"] });
    const parts = data.candidates?.[0]?.content?.parts || [];
    const img = parts.find(p => p.inlineData || p.inline_data);
    const val = img?.inlineData || img?.inline_data;
    if (!val?.data) throw new Error("Il modello non ha restituito un’immagine. Verifica che il modello immagine sia abilitato per la tua chiave.");
    res.json({ imageBase64: val.data, mimeType: val.mimeType || val.mime_type || "image/png" });
  } catch (e) { res.status(502).json({ error: e.message }); }
});

app.post("/api/generate-listing", requireSetup, requireLicense, validate, async (req, res) => {
  try {
    const { imageBase64, mimeType, brand, size, condition, notes } = req.body;
    const prompt = "Sei un esperto di annunci Vinted Italia. Analizza la foto e crea un annuncio in italiano. Brand indicato dall'utente: " + (brand || "non specificato") + ". Taglia: " + (size || "non specificata") + ". Condizioni dichiarate: " + (condition || "non specificate") + ". Note: " + (notes || "nessuna") + ". Non inventare caratteristiche, materiali, autenticità o difetti non verificabili. Restituisci SOLO JSON valido con chiavi titoloPrincipale (massimo 65 caratteri), titoliAlternativi (array di 3 stringhe), descrizione e hashtags (array di 6-8 hashtag).";
    const data = await gemini(TEXT_MODEL, [{ text: prompt }, { inline_data: { mime_type: mimeType, data: imageBase64 } }], { responseMimeType: "application/json", temperature: 0.6 });
    const raw = data.candidates?.[0]?.content?.parts?.map(p => p.text || "").join("") || "{}";
    const cleaned = raw.replace(/^\`\`\`(?:json)?\s*/i, "").replace(/\s*\`\`\`$/, "");
    res.json({ listing: JSON.parse(cleaned) });
  } catch (e) { res.status(502).json({ error: e.message }); }
});

export default app;
