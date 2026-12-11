import express from "express";
import helmet from "helmet";
import rateLimit from "express-rate-limit";

const app = express();
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "20mb" }));
app.use(rateLimit({ windowMs: 60_000, max: 20, standardHeaders: true, legacyHeaders: false }));

const KEY = process.env.GEMINI_API_KEY;
const IMAGE_MODEL = process.env.GEMINI_IMAGE_MODEL || "gemini-3.1-flash-image";
const TEXT_MODEL = process.env.GEMINI_TEXT_MODEL || "gemini-3-flash-preview";

app.get("/api/health", (_req, res) => res.json({ ok: true, configured: Boolean(KEY) }));

function validate(req, res, next) {
  const { imageBase64, mimeType } = req.body || {};
  if (!KEY) return res.status(503).json({ error: "Backend non configurato: manca GEMINI_API_KEY." });
  if (typeof imageBase64 !== "string" || imageBase64.length > 17_000_000) return res.status(400).json({ error: "Immagine mancante o troppo grande." });
  if (!["image/jpeg", "image/png", "image/webp"].includes(mimeType)) return res.status(400).json({ error: "Formato immagine non supportato." });
  next();
}

async function gemini(model, parts, generationConfig = {}) {
  const response = await fetch("https://generativelanguage.googleapis.com/v1beta/models/" + model + ":generateContent?key=" + encodeURIComponent(KEY), {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ contents: [{ role: "user", parts }], generationConfig })
  });
  const data = await response.json();
  if (!response.ok) throw new Error(data.error?.message || "Errore dal servizio AI (" + response.status + ")");
  return data;
}

app.post("/api/generate-image", validate, async (req, res) => {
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

app.post("/api/generate-listing", validate, async (req, res) => {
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
