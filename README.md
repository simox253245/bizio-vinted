# Vinted Studio AI

Web app in italiano per preparare foto prodotto e testi per annunci Vinted.

## Avvio locale
1. Installa Node.js 20 o superiore.
2. Esegui `npm install`.
3. Copia `.env.example` in `.env` e inserisci la tua chiave Gemini.
4. Esegui `npm start` e apri `http://localhost:3000`.

## Deploy
Pubblica come servizio Node.js (Render, Railway o equivalente), directory root del repository, build command `npm install`, start command `npm start`. Configura `GEMINI_API_KEY` nelle variabili segrete del servizio. Non inserire mai la chiave nel frontend o in GitHub.

La UI è servita da `public/index.html`; il backend fornisce `/api/generate-image`, `/api/generate-listing` e `/api/health`.

I modelli Gemini predefiniti sono configurabili con `GEMINI_IMAGE_MODEL` e `GEMINI_TEXT_MODEL`. Verifica che siano disponibili per il tuo progetto/chiave API.
