# Parlance Call Bridge Server

Powers **both** real-time translated call modes in Parlance (iOS & Android):
1. **Real Phone Number Calls (Twilio VoIP):** Dial any regular mobile/landline number. You speak in your language; the recipient hears your translated voice on their regular phone (no app needed).
2. **Free Internet Link Calls (Zero Twilio Required):** Create a call room and share the link via WhatsApp/iMessage. The other person taps the link in Safari or Chrome and joins a live two-way translated call for free.

## Quick Local Run (Mac / PC)

```bash
cd call-bridge
cp .env.example .env
# Edit .env and set GEMINI_API_KEY (plus optional TWILIO_* credentials for real phone calls)
npm install
npm start
```

Expose over HTTPS for mobile testing (e.g. `ngrok http 8080`), set `PUBLIC_BASE_URL=https://xxxx.ngrok-free.app` in `.env`, then paste that URL into **Parlance → Call tab → Call Bridge Server**.

## 1-Command Cloud Run Deploy

```bash
gcloud run deploy parlance-call-bridge \
  --source . \
  --region asia-south1 \
  --allow-unauthenticated \
  --set-env-vars GEMINI_API_KEY=your_key,PUBLIC_BASE_URL=https://your-service.run.app
```

Add `TWILIO_ACCOUNT_SID`, `TWILIO_AUTH_TOKEN`, and `TWILIO_PHONE_NUMBER` from [console.twilio.com](https://console.twilio.com) to enable real phone number calling.
