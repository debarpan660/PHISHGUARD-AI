# PHISHGUARD AI

**Intelligent Phishing URL and Message Detection System**  
*"Detect Threats. Protect Digital Identity."*

PHISHGUARD AI is a Security Operations Center (SOC) web application designed for detecting phishing URLs and social-engineering messages using deterministic lexical/regex heuristics combined with live **VirusTotal API v3** threat intelligence.

---

## Architecture Overview

- **Frontend (`src/`)**: React 19, TypeScript, Tailwind CSS, Lucide Icons, and Recharts visualizations.
- **Backend (`server.ts`, `server/`)**: Node.js + Express REST API serving both the Vite SPA and hardened `/api/*` security endpoints.
- **Detection Engines (`server/services/`)**:
  - `urlAnalyzer.ts`: Non-visiting URL parser and deduplicated rule-based scoring engine (`0–100`).
  - `messageAnalyzer.ts`: Regex and pattern-based social-engineering analyzer for SMS, Email, WhatsApp, and general text.
  - `virusTotalService.ts`: Server-side VirusTotal API v3 integration (`POST /urls`, `GET /analyses/{id}` polling, `GET /urls/{url_id}` unpadded base64url lookup).
  - `combinedScorer.ts`: Transparent risk combiner merging local heuristic evidence with VirusTotal engine ratios.
- **Storage**: Browser `localStorage` stores masked scan summaries for dashboard charts and scan history without exposing raw message bodies or sensitive query parameters.

---

## Security & Privacy Safeguards

1. **No Arbitrary Website Fetching / SSRF Prevention**: Submitted URLs are parsed locally with Node's `URL` parser and are never fetched or opened by the server or client. External requests communicate strictly with the pinned official host `https://www.virustotal.com/api/v3`.
2. **Server-Side API Key Protection**: `VIRUSTOTAL_API_KEY` is read strictly on the server via `process.env` and is never exposed in frontend JavaScript or client requests.
3. **Explicit User Consent & Sensitive Parameter Blocking**: URLs are only sent to VirusTotal when the user provides explicit consent. URLs containing embedded credentials (`user:pass@`), JWTs, OTPs, or sensitive query keys (`token`, `password`, `secret`, `auth`, etc.) are automatically blocked from external submission.
4. **Message Privacy**: Message content is never transmitted to VirusTotal or external APIs, and raw sensitive message text is redacted before saving local scan summaries.
5. **Rate Limiting & Payload Bounds**: Express routes enforce IP-based sliding-window rate limiting, HTTP 429 handling, security headers, and a 64 KB JSON payload limit.

---

## Setup & Configuration

### 1. Install Dependencies
```bash
npm install
```

### 2. Configure Environment Variables
Copy `.env.example` or configure the secret in your runtime environment:
```env
VIRUSTOTAL_API_KEY="your_virustotal_api_v3_key"
```
> If `VIRUSTOTAL_API_KEY` is not set, local URL heuristic scanning and Message scanning continue working normally, while VirusTotal lookups display `"External threat intelligence is temporarily unavailable."`

### 3. Run in Development
```bash
npm run dev
```
The Express + Vite application starts on `http://localhost:3000`.

### 4. Build for Production
```bash
npm run build
```

---

## Running Automated Tests

Run the unit test suite covering URL parsing, invalid URL handling, deduplicated scoring, message detection, VirusTotal API v3 polling/error handling, combined scoring, dashboard statistics, and report exports:

```bash
npm test
```

## Typechecking

```bash
npm run lint
```
