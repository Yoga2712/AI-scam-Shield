# AI Scam Shield

**Detect, Explain & Prevent Digital Scams** — A full-stack web application built with **Next.js (TypeScript)** and **FastAPI (Python)** that evaluates suspicious messages, URLs, and uploaded screenshots for **phishing**, **fake offers**, **fraudulent websites**, and **social engineering**.

## Key Features
- **`POST /api/v1/analyze`**: Accepts `application/json` (`message`, `url`) and `multipart/form-data` (`message`, `url`, `screenshot`) and returns a structured JSON verdict with:
  - `risk_level` (`low` | `medium` | `high` | `critical`) & `risk_score` (`0..100`)
  - `scam_category` (`phishing` | `fake_offer` | `fraudulent_website` | `social_engineering` | `legitimate` | `unknown`)
  - `risk_reasons` (specific signals found with severity and matched evidence)
  - `actionable_steps` (clear, prioritized next actions)
- **Safe Static URL Parsing (Zero Blind Fetching)**: Inspects schemes, defanged URLs (`hxxps://`, `[.]`), Punycode/IDN homoglyphs, typosquatting, brand impersonation, `@` credential masking, private/loopback IP literals, URL shorteners, and sensitive paths **without making outbound network requests**.
- **Strict Input Validation & Rate Limiting**: Enforces length caps, magic-byte & Pillow decompression-bomb validation on uploaded PNG/JPEG/WEBP images, and sliding-window IP rate limiting (`429 Too Many Requests` + `Retry-After`).
- **Clean UI with Sample Test Cases**: Interactive Next.js workspace with one-click sample test cases, drag-and-drop screenshot upload, Safe Static URL Anatomy cards, recent scan history, and JSON export.

## Running Locally

### 1. Backend (FastAPI)
```powershell
cd backend
pip install -r requirements.txt
uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

Run backend tests:
```powershell
python -m pytest backend/tests/test_analyze.py -v
```

### 2. Frontend (Next.js)
```powershell
cd frontend
npm install
npm run dev
```

Open `http://localhost:3000` in your browser.
