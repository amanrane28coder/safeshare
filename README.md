<div align="center">

<img src="assets/hero.svg" alt="SafeShare — paste anything before you share it. Risk 100/100, do not share yet, 100% local." width="100%">

# SafeShare

**Paste anything before you share it. It finds the secrets you didn't know were in there.**

[![Live demo](https://img.shields.io/badge/live_demo-amanrane28coder.github.io%2Fsafeshare-C87555?style=flat-square)](https://amanrane28coder.github.io/safeshare/)
[![Tests](https://img.shields.io/badge/tests-66%2F66_passing-2E7D32?style=flat-square)](#run-it)
[![ML precision](https://img.shields.io/badge/ML_precision-1.000_(synthetic)-141311?style=flat-square)](#the-ai-on-device-not-in-a-chat-log)
[![ML recall](https://img.shields.io/badge/ML_recall-0.905_(synthetic)-141311?style=flat-square)](#the-ai-on-device-not-in-a-chat-log)
[![Network requests](https://img.shields.io/badge/network_requests-0-141311?style=flat-square)](#how-it-works)
[![Built for](https://img.shields.io/badge/SLAY_HACKS_2026-responsible_AI-C87555?style=flat-square)](#devpost-copy-draft)

### [▶ Live demo](https://amanrane28coder.github.io/safeshare/) · [Source](https://github.com/amanrane28coder/safeshare)

*No install, no account, no upload. Open the demo — the messy sample loads at risk 100/100.*

</div>

| 14 leaks in one paste | 19 detectors | 1 on-device ML classifier | 66/66 tests | 0 network requests |
|:---:|:---:|:---:|:---:|:---:|
| risk **100/100** → share-safe copy in one click | keys, tokens, Aadhaar/PAN, UPI, cards | catches unknown formats regex misses | web/CLI parity verified | works offline, single file |

## The problem

| | |
|---|---|
| **What people do** | Paste logs, `.env` files, error traces and support tickets into ChatGPT/Claude, Discord and GitHub issues — every day, to get help faster. |
| **What leaks with it** | Live API keys, GitHub tokens, database passwords, Aadhaar/PAN numbers, UPI IDs, phone numbers, card numbers. |
| **Why existing scanners miss it** | gitleaks/trufflehog scan repos and commits. The leak here happens in a chat box, *before* anything is committed — and India-specific PII (Aadhaar, PAN, UPI, IFSC) is not in their rule sets. |
| **Why not just ask an LLM** | Sending secrets to a model to check for secrets defeats the purpose. The guardrail has to run where the data already is: on your device. |

## What SafeShare does

Paste → **risk score 0–100 with a verdict** (Safe to share / Do not share yet) → findings table → share-safe copy.

| Feature | Detail |
|---|---|
| **19 deterministic detectors** | OpenAI/Anthropic, Stripe, GitHub, AWS, Google, Slack, JWT, Bearer, DB-URL passwords, private keys, generic secret assignments, Aadhaar, PAN, UPI, Indian mobile, IFSC, email, cards, internal IPs |
| **Checksum validation** | Aadhaar verified with **Verhoeff**, cards with **Luhn** — random 12/16-digit numbers don't false-alarm |
| **On-device ML classifier** | Logistic regression over 15 token features, shipped weights, explainable per finding — flags unknown-format secrets (demo token scores 0.84) |
| **False-positive discipline** | Git SHAs, UUIDs, `your-api-key-here`, example.com explicitly **not flagged**; clean sample scores exactly **0/100** |
| **Every finding explained** | Severity chip, masked value → placeholder, confidence (certain/likely), why flagged, what it unlocks, how to fix/rotate |
| **3 sharing modes** | Share with AI / publicly / with team — team keeps emails, still kills secrets; public raises mobile severity |
| **"What the AI would learn"** | In AI mode, lists exactly what a model/provider would retain from your paste |
| **Consistent placeholders** | Same value → same placeholder (`[AI_API_KEY_1]` both times), so the redacted copy still reads correctly |
| **Exports** | Copy redacted · GitHub issue markdown · Discord-safe (2000-char aware) · generated `.env.example` with blank values |
| **Rotate checklist** | Per-leak fix steps for everything critical/high |
| **Guarantee, test-asserted** | Full secrets never appear in any output, export or CLI print — redacted forms only |

## The AI: on-device, not in a chat log

SafeShare is a **responsible-AI** guardrail (SLAY area: responsible AI; criterion: AI Integration and Responsible Use). Its AI is a small, explainable model running locally:

- **Model:** logistic regression implemented from scratch in pure JS, weights shipped in-file. Features: entropy, length, charset mix, context keywords, assignment shape, known prefixes, digit/symbol ratios — with negative features for git SHAs, UUIDs, paths and placeholders.
- **Explainable:** every ML finding shows its score and top feature contributions, e.g. `entropy +2.31 · context +2.20 · classes +1.05`.
- **Measured honestly:** seeded synthetic held-out set, 200 secret-like / 200 benign tokens → **precision 1.000, recall 0.905** at threshold 0.80. Synthetic-only evaluation, labelled as such — not a real-world benchmark claim.
- **No LLM call, ever.** Deterministic detectors + on-device ML, zero upload. That is the design choice, not a limitation.

## How it works

```mermaid
flowchart LR
  A[Your paste] --> B[19 deterministic detectors<br/>checksums + allowlists]
  A --> C[On-device ML classifier<br/>logistic regression, explainable]
  B --> D[Overlap resolution<br/>severity + span]
  C --> D
  D --> E[Risk score 0-100 + verdict<br/>findings: why · unlocks · fix]
  E --> F[Share-safe copy]
  E --> G[GitHub / Discord / .env.example]
  E --> H[Rotate checklist]
```

One engine (`safeshare.mjs`) powers the web UI and the CLI. Parity is test-verified by extracting the embedded engine from `index.html` and comparing outputs on both samples.

## Tech stack

| Layer | Choice | Why |
|---|---|---|
| Web | Single-file HTML/CSS/vanilla JS, zero external refs | Offline, auditable, nothing to upload to |
| Engine | Pure JS (`safeshare.mjs`), no dependencies | Same source in browser + CLI, parity-tested |
| ML | Logistic regression from scratch, 15 features | Explainable verdicts, runs where the data is |
| Validation | Verhoeff (Aadhaar), Luhn (cards), entropy + context | Kill false positives, keep trust |
| Tests | `node test.mjs` — 66 checks | Detectors, checksums, modes, exports, ML, CLI exit codes, parity |

## Run it

```bash
# Web — just open it (messy synthetic sample loads by default)
open index.html

# CLI — exit 1 if critical/high found, secrets printed redacted only
node safeshare.mjs <file> [--mode ai|public|team] [--redact]

# Tests
node test.mjs   # PASS: 66/66 checks
```

Live demo: **https://amanrane28coder.github.io/safeshare/**

---

## Devpost copy (draft)

**Name:** SafeShare
**Tagline:** Paste anything before you share it — it finds the secrets you didn't know were in there.

**Inspiration:** 14 leaks hid in one ordinary deploy log I wrote as a test: 2 AI keys, a GitHub token, a database password, an Aadhaar number, a card. Developers paste exactly this into AI chats and Discord every day. The guardrail has to run *before* the paste — and it cannot itself send your secrets anywhere.

**What it does:** 19 detectors + 1 on-device ML classifier scan your paste locally in milliseconds. You get a 0–100 risk score with a plain verdict, findings with severity, confidence, why-flagged evidence and "what this unlocks", a redacted share-safe copy with consistent placeholders (`[AI_API_KEY_1]` — same value, same placeholder), GitHub/Discord/.env.example exports, and a rotate checklist. In "Share with AI" mode it tells you exactly what the model/provider would retain.

**How I built it:** Solo, Dec 25, 2026, for SLAY HACKS. Pure JS, single-file web app + CLI sharing one engine. Aadhaar validated with Verhoeff checksum, cards with Luhn, so random 12-digit numbers don't false-alarm. The ML classifier is logistic regression over 15 token features with shipped weights — explainable per finding, no API, no upload. 66/66 tests, including seeded synthetic ML evaluation (precision 1.000 / recall 0.905, synthetic-only) and a guarantee test: full secrets never appear in any output.

**Challenges:** False positives kill trust in a safety tool. Git SHAs look like secrets, UUIDs look like tokens, `your-api-key-here` looks like a key. Checksum validation, placeholder allowlists, SHA/UUID negative features in the classifier, and context limited to the same line fixed each class — the clean sample scores exactly 0.

**Accomplishments:** 100/100-risk messy paste → share-safe copy in one click; unknown-format secret caught by ML at score 0.84 with feature contributions shown; zero network requests; web and CLI provably identical engine.

**What I learned:** AI safety tooling doesn't always need a bigger model — sometimes the meaningful AI application is a small explainable model running where the data already is, precisely so the data never leaves.

**What's next:** Browser extension that intercepts paste into AI chat boxes, screenshot OCR scanning, team policy files, more India-specific identifiers (EPIC, driving licence).

**Built with:** JavaScript (vanilla), Node.js, logistic regression implemented from scratch. No external APIs.
**Disclosure:** Original solo work, built Dec 25, 2026 for SLAY HACKS. All sample secrets are synthetic and fake.

## Demo video script (~2 min)

- **0:00–0:15 Problem/who:** Title card (`thumbnail.html`). "Every day, developers paste logs into AI chats — with live keys inside. I'm Aman, this is SafeShare."
- **0:15–1:45 Working demo:** Messy sample loads: risk 100/100, verdict "Do not share yet", 14 findings. Click an Aadhaar finding — checksum-validated, "what this unlocks: identity fraud". Show "What the AI would learn" panel. Paste an unknown-format token — ML classifier flags it, feature contributions visible. Switch to clean sample — 0/100, "Safe to share", git SHA and UUID not flagged. Back to messy: Copy redacted, show placeholders; export .env.example. Run CLI on a file, exit code 1.
- **1:45–2:15 How built / next:** Architecture diagram. "Deterministic detectors plus on-device ML — no LLM call, because sending secrets to check for secrets defeats the purpose." Next: paste-intercept extension. End on title card.

## Screenshot checklist (annotated, 6)

1. Hero: headline + giant risk 100/100 + verdict. Caption: "14 leaks in one paste".
2. Findings rows: Aadhaar + API key with confidence/why/unlocks/fix. Caption: "Checksum-validated, explainable".
3. "What the AI would learn" panel. Caption: "Know what the model retains".
4. ML finding with feature contributions (paste unknown token first). Caption: "On-device ML catches unknown formats".
5. Clean sample 0/100, "Safe to share". Caption: "Git SHAs and UUIDs not flagged".
6. Share-safe copy + export buttons in the rail. Caption: "GitHub / Discord / .env.example in one click".
Plus `thumbnail.html` screenshot as first image / video first frame, and `assets/hero.svg` as the repo banner.

## Submission checklist — deadline Dec 26, 2026 03:30 IST

- [ ] Record 2-min video per script (title card first frame)
- [ ] Take 6 screenshots per checklist
- [ ] Push redesign + `assets/hero.svg` — only on Aman's explicit word
- [ ] Devpost form from copy above; submit only on Aman's explicit word
- [ ] Verify no real secrets anywhere (samples are synthetic/fake)
