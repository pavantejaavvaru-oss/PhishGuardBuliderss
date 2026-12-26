# PhishGuard Frontend

React 19 + TypeScript + Vite UI for **PhishGuard** — Cybersecurity Threat Intelligence & Explainable Phishing Detection Platform.

## Structure
- `app/main.tsx` — Entry point
- `app/App.tsx` — Google/GitHub OAuth sign-in screen and navigation across Dashboard, URL Scanner, Relationship Explorer, IP Intelligence, Threat Timeline, Reference Library, and Settings
- `app/theme.css` — Centralized CSS variables, glowing red-shield grid theme, 5-band severity badges, 44 px mobile tap targets, reduced-motion support
- `components/` — Reusable UI components (`CyberShieldHero.tsx`, `ExplainablePanel.tsx` with band advice + triggered-first/collapsed-clear ordering, `PdfReportButton.tsx` matching screen sections 1–5, `ReferenceLibraryView.tsx`, `RelationshipGraph.tsx`, `RiskBadge.tsx`, `SimilarExamplesPanel.tsx`, `ThreatTimelineView.tsx`)
- `lib/api.ts` — API client (communicates only over `/api/*` with `credentials: 'include'`)
- `tests/frontend.test.mjs` — Automated smoke & regression tests (`5/5`)
- `types.ts` — Shared TypeScript interfaces

## Setup
```bash
cp .env.example .env
npm install
```

## Build, Test & Preview
```bash
npx tsc --noEmit
npm run build
node --test tests/frontend.test.mjs
npm run preview
```

Open **http://localhost:4173** (proxies `/api/*` to `VITE_API_URL` from `.env`).
