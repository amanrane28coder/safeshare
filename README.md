# SafeShare — paste anything before you share it

**14 leaks in one paste. Risk 100/100 → share-safe copy in one click. 100% local, no LLM call.**

SafeShare is a **responsible-AI** guardrail for the AI-sharing era (SLAY area: responsible AI; criterion: AI Integration and Responsible Use): developers and students paste logs, `.env` files, error traces and support tickets into ChatGPT/Claude/Discord/GitHub issues every day — and leak API keys, tokens, passwords, Aadhaar/PAN numbers, UPI IDs and phone numbers with them. SafeShare scans the paste **on your device**, explains what each leak unlocks, redacts with consistent placeholders, and gives you a share-safe copy plus a rotate checklist.

## Why no LLM? (deliberate design choice)

Sending secrets to a model to check for secrets defeats the purpose. SafeShare's AI is **on-device**: a logistic-regression secret classifier in pure JS with shipped weights (entropy, length, charset mix, context keywords, prefix patterns, position features) that catches unknown-format secrets regex misses and shows its feature contributions per finding. Deterministic detectors + explainable ML, zero upload, works offline.

- **19 deterministic detectors**: OpenAI/Anthropic, Stripe, GitHub, AWS, Google, Slack, JWT, Bearer, DB-URL passwords, private keys, generic secret assignments, Aadhaar (Verhoeff checksum), PAN, UPI, Indian mobile, IFSC, email, cards (Luhn), internal IPs.
- **ML classifier**: synthetic held-out set (200 secret-like / 200 benign tokens, seeded): **precision 1.000, recall 0.905** at threshold 0.80. Honest label: synthetic-only evaluation, not real-world benchmark.
- **False-positive discipline**: checksum validation, placeholder/example allowlist, git SHA and UUID explicitly not flagged, confidence (certain/likely) + why-flagged on every finding. Clean sample scores 0/100.
- **3 sharing modes**: Share with AI / publicly / with team (team keeps emails, still kills secrets).
- **"What the AI would learn" panel**: in AI mode, lists exactly what a model/provider would retain from your paste.
- **Exports**: redacted copy, GitHub issue-safe markdown, Discord-safe text (2000-char aware), generated `.env.example` with blank values.
- **66/66 tests passing** (`node test.mjs`), web/CLI parity verified — the browser embeds the identical engine source.

## Run it

- Web: open `index.html` (single file, offline, zero external requests). Messy synthetic sample loads by default.
- CLI: `node safeshare.mjs <file> [--mode ai|public|team] [--redact]` — exit 1 if critical/high found, secrets printed redacted only.

## Architecture

```mermaid
flowchart LR
  A[Your paste] --> B[19 deterministic detectors<br/>checksums + allowlists]
  A --> C[On-device ML classifier<br/>logistic regression, explainable]
  B --> D[Overlap resolution<br/>severity + span]
  C --> D
  D --> E[Risk score 0-100<br/>findings: confidence + why]
  E --> F[Share-safe copy]
  E --> G[GitHub / Discord / .env.example exports]
  E --> H[Rotate checklist]
```

Same engine (`safeshare.mjs`) powers web UI and CLI; parity is test-verified by extracting the embedded engine from `index.html` and comparing outputs.

---

## Devpost copy (draft)

**Name:** SafeShare
**Tagline:** Paste anything before you share it — it finds the secrets you didn't know were in there.

**Inspiration:** 14 leaks hid in one ordinary deploy log I wrote as a test: 2 AI keys, a GitHub token, a database password, an Aadhaar number, a card. Developers paste exactly this into AI chats and Discord every day. The guardrail has to run *before* the paste — and it cannot itself send your secrets anywhere.

**What it does:** 19 detectors + 1 on-device ML classifier scan your paste locally in milliseconds. You get a 0–100 risk score, findings grouped by severity with confidence, why-flagged evidence and "what this unlocks", a redacted share-safe copy with consistent placeholders (`[AI_API_KEY_1]` — same value, same placeholder), GitHub/Discord/.env.example exports, and a rotate checklist. In "Share with AI" mode it tells you exactly what the model/provider would retain.

**How I built it:** Solo, Dec 25, 2026, for SLAY HACKS. Pure JS, single-file web app + CLI sharing one engine. Aadhaar validated with Verhoeff checksum, cards with Luhn, so random 12-digit numbers don't false-alarm. The ML classifier is logistic regression over 15 token features with shipped weights — explainable per finding, no API, no upload. 66/66 tests, including seeded synthetic ML evaluation (precision 1.000 / recall 0.905, synthetic-only) and a guarantee test: full secrets never appear in any output.

**Challenges:** False positives kill trust in a safety tool. Git SHAs look like secrets, UUIDs look like tokens, `your-api-key-here` looks like a key. Checksum validation, placeholder allowlists, SHA/UUID negative features in the classifier, and context limited to the same line fixed each class — the clean sample scores exactly 0.

**Accomplishments:** 100/100-risk messy paste → share-safe copy in one click; unknown-format secret caught by ML at score 0.84 with feature contributions shown; zero network requests; web and CLI provably identical engine.

**What I learned:** AI safety tooling doesn't always need a bigger model — sometimes the meaningful AI application is a small explainable model running where the data already is, precisely so the data never leaves.

**What's next:** Browser extension that intercepts paste into AI chat boxes, screenshot OCR scanning, team policy files, more India-specific identifiers (EPIC, driving licence).

**Built with:** JavaScript (vanilla), Node.js, logistic regression implemented from scratch. No external APIs.
**Disclosure:** Original solo work, built Dec 25, 2026 for SLAY HACKS. All sample secrets are synthetic and fake.

## Demo video script (~2 min)

- **0:00–0:15 Problem/who:** Title card (`thumbnail.html`). "Every day, developers paste logs into AI chats — with live keys inside. I'm Aman, this is SafeShare."
- **0:15–1:45 Working demo:** Messy sample loads: risk 100/100, 14 findings. Click an Aadhaar finding — checksum-validated, "what this unlocks: identity fraud". Show "What the AI would learn" panel. Paste an unknown-format token — ML classifier flags it, feature contributions visible. Switch to clean sample — 0/100, git SHA and UUID not flagged. Back to messy: Copy redacted, show placeholders; export .env.example. Run CLI on a file, exit code 1.
- **1:45–2:15 How built / next:** Architecture diagram. "Deterministic detectors plus on-device ML — no LLM call, because sending secrets to check for secrets defeats the purpose." Next: paste-intercept extension. End on title card.

## Screenshot checklist (annotated, 6)

1. Hero: messy sample, risk 100/100, counts line visible. Caption: "14 leaks in one paste".
2. Findings close-up: Aadhaar + API key with confidence/why/unlocks. Caption: "Checksum-validated, explainable".
3. "What the AI would learn" panel. Caption: "Know what the model retains".
4. ML finding with feature contributions (paste unknown token first). Caption: "On-device ML catches unknown formats".
5. Clean sample 0/100. Caption: "Git SHAs and UUIDs not flagged".
6. Share-safe copy + export buttons. Caption: "GitHub / Discord / .env.example in one click".
Plus `thumbnail.html` screenshot as first image / video first frame.

## Submission checklist — deadline Dec 26, 2026 03:30 IST

- [ ] Open `index.html` once in browser, click through modes/exports (not yet browser-rendered)
- [ ] Record 2-min video per script (title card first frame)
- [ ] Take 6 screenshots per checklist
- [ ] Create public repo, push `index.html`, `safeshare.mjs`, `test.mjs`, `README.md`, `thumbnail.html` — only on Aman's explicit word
- [ ] Devpost form from copy above; submit only on Aman's explicit word
- [ ] Verify no real secrets anywhere (samples are synthetic/fake)
