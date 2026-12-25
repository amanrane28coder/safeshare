<div align="center">

<img src="assets/hero.svg" alt="SafeShare — paste anything before you share it. Risk 100/100, do not share yet, 100% local." width="100%">

# SafeShare

**Paste anything before you share it. It finds the secrets you didn't know were in there.**

[![Live demo](https://img.shields.io/badge/live_demo-amanrane28coder.github.io%2Fsafeshare-C87555?style=flat-square)](https://amanrane28coder.github.io/safeshare/)
[![Tests](https://img.shields.io/badge/tests-71%2F71_passing-2E7D32?style=flat-square)](#run-it)
[![ML precision](https://img.shields.io/badge/ML_precision-1.000_(synthetic)-141311?style=flat-square)](#the-ai-on-device-not-in-a-chat-log)
[![ML recall](https://img.shields.io/badge/ML_recall-0.905_(synthetic)-141311?style=flat-square)](#the-ai-on-device-not-in-a-chat-log)
[![Network requests](https://img.shields.io/badge/network_requests-0-141311?style=flat-square)](#how-it-works)
[![Built for](https://img.shields.io/badge/SLAY_HACKS_2026-responsible_AI-C87555?style=flat-square)](#devpost-copy-draft)
[![License: MIT](https://img.shields.io/badge/license-MIT-141311?style=flat-square)](LICENSE)

### [▶ Live demo](https://amanrane28coder.github.io/safeshare/) · [Source](https://github.com/amanrane28coder/safeshare)

*No install, no account, no upload. Open the demo — the messy sample loads at risk 100/100.*

</div>

```text
BEFORE — what you were about to paste into an AI chat (synthetic, masked):
  OPENAI_API_KEY=sk-***ij        GITHUB_TOKEN=ghp_***90
  DATABASE_URL=postgres://admin:***@db.example.com/prod
  Aadhaar 2345 **** ****         Card 4111 **** **** ****

AFTER — SafeShare share-safe copy, same meaning, zero secrets:
  OPENAI_API_KEY=[AI_API_KEY_1]  GITHUB_TOKEN=[GITHUB_TOKEN_1]
  DATABASE_URL=postgres://admin:[DB_PASSWORD_1]@db.example.com/prod
  Aadhaar [AADHAAR_1]            Card [CARD_1]
  Risk 100/100 "Do not share yet"  →  re-scan of redacted copy: 0/100
```

| 14 leaks in one paste | 19 detectors | 1 on-device ML classifier | 71/71 tests | 0 network requests |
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

## Benchmarks (honest, reproducible)

| Measure | Result | How |
|---|---|---|
| ML precision / recall | **1.000 / 0.905** | Seeded synthetic held-out, 200 secret-like / 200 benign tokens, threshold 0.80 (`node test.mjs`) |
| False positives on benign set | **0 / 200** | Same synthetic set; git SHAs, UUIDs, paths, placeholders included |
| Clean sample | **0/100, 0 findings** | SHA + UUID + placeholder + example.com decoys kept |
| Messy sample | **100/100, 14 findings** | 625-char synthetic deploy log |
| Scan latency | **~0.4 ms** (625 chars), **~19 ms** (31 KB) | Node timing, mean of 200 / 20 runs, Dec 25, 2026, this workspace |
| Network requests | **0** | CSP `connect-src 'none'` in `index.html` — verify in DevTools |
| Tests | **71/71** | `node test.mjs` — detectors, checksums, modes, exports, ML, CLI `--json`, CSP, web/CLI parity |

Synthetic-only ML numbers, labelled as such — not a real-world benchmark claim. No ablation is claimed: detectors and ML are complementary (regex catches known formats with certainty; ML catches unknown formats, demo token 0.84), and the test suite asserts both paths separately.

## Limitations — human review still required

- **Not a guarantee.** A novel secret format with low entropy, split across lines, or encoded (base64 chunks, reversed, in an image) can evade detection. SafeShare lowers risk; it does not certify a paste clean.
- **Context is same-line.** Detectors use local context to kill false positives; a key with no label and no known prefix relies on the ML classifier alone.
- **India PII coverage is the listed set** (Aadhaar, PAN, UPI, mobile, IFSC) — not EPIC, driving licence or passport yet.
- **Already leaked?** Redaction does not un-leak. Anything critical/high that was shared must be rotated — the checklist says how, per finding.
- **Review before you share.** Read the redacted copy once yourself. You are the last detector.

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
| Tests | `node test.mjs` — 71 checks | Detectors, checksums, modes, exports, ML, CLI exit codes, parity |

## Run it

```bash
# Web — just open it (messy synthetic sample loads by default)
open index.html

# CLI — secrets printed masked only, never in full
node safeshare.mjs <file> [--mode ai|public|team] [--redact] [--json]

# Tests
node test.mjs   # PASS: 71/71 checks
```

### CLI exit codes

| Exit | Meaning |
|---|---|
| `0` | No critical/high findings — safe to share |
| `1` | Critical/high found — do not share; rotate per checklist |
| `2` | Usage error / file unreadable |

`--json` prints a machine-readable summary (score, risk, counts, findings with type/severity/confidence/**masked** value only — never a full secret) for scripts and CI. Exit codes are unchanged.

### Use in GitHub Actions

```yaml
- name: SafeShare scan
  run: |
    node safeshare.mjs path/to/file.txt --json > safeshare-report.json
    # exit 1 fails the job if a critical/high secret is present
```

### File tree

```text
safeshare/
├── index.html        # single-file web app (engine embedded, CSP connect-src 'none')
├── safeshare.mjs     # engine + CLI (same source as web, parity-tested)
├── test.mjs          # 71 checks: detectors, ML, CLI, CSP, parity
├── thumbnail.html    # demo video title card
├── assets/hero.svg   # README banner
├── LICENSE           # MIT
└── README.md
```

Live demo: **https://amanrane28coder.github.io/safeshare/**

---

## Devpost copy (draft)

**Name:** SafeShare
**Tagline:** Paste anything before you share it — it finds the secrets you didn't know were in there.
**Built with:** `javascript` `machine-learning` `responsible-ai` `privacy` `security`

**Try it:** ▶ Live demo https://amanrane28coder.github.io/safeshare/ · Source https://github.com/amanrane28coder/safeshare — no install, no account; the messy sample loads at risk 100/100.

**Inspiration:** [edit to your words — personal moment: e.g. "I almost pasted a deploy log into an AI chat to debug it, then saw my own API key sitting in line 3."] That is the moment SafeShare exists for. 14 leaks hid in one ordinary deploy log I wrote as a test: 2 AI keys, a GitHub token, a database password, an Aadhaar number, a card. Developers and students paste exactly this into AI chats and Discord every day. The guardrail has to run *before* the paste — and it cannot itself send your secrets anywhere.

**What it does:** 14 leaks → risk 100/100 → share-safe copy in one click, 100% local. 19 detectors + 1 on-device ML classifier scan your paste in ~0.4 ms. You get a 0–100 risk score with a plain verdict (Safe to share / Do not share yet), findings with severity, confidence, why-flagged evidence and "what this unlocks", a redacted copy with consistent placeholders (`[AI_API_KEY_1]` — same value, same placeholder), GitHub/Discord/.env.example exports, and a rotate checklist. In "Share with AI" mode it tells you exactly what the model/provider would retain. Re-scanning the redacted copy scores 0/100 — proof, not promise.

### AI Integration and Responsible Use

Sending secrets to a model to check for secrets defeats the purpose — so SafeShare's AI runs where the data already is. The ML classifier is logistic regression implemented from scratch over 15 token features (entropy, charset, context, prefixes, SHA/UUID negative features), weights shipped in-file, explainable per finding with feature contributions. It catches unknown-format secrets regex misses (demo token 0.84). Measured honestly: seeded synthetic held-out set → precision 1.000, recall 0.905, 0 false positives in 200 benign tokens, labelled synthetic-only. Privacy is enforced, not promised: the page ships CSP `connect-src 'none'`, so it *cannot* make a network request — verify in DevTools. Raw values never cross the boundary; only masked values and placeholders leave the scan, test-asserted.

**How I built it:** Solo, Dec 25, 2026, for SLAY HACKS. Pure JS, single-file web app + CLI sharing one engine (parity test-verified). Aadhaar validated with Verhoeff checksum, cards with Luhn, so random 12/16-digit numbers don't false-alarm. 71/71 tests, including the synthetic ML evaluation and a guarantee test: full secrets never appear in any output, export or CLI JSON.

**Challenges:** False positives kill trust in a safety tool. Git SHAs look like secrets, UUIDs look like tokens, `your-api-key-here` looks like a key. Checksum validation, placeholder allowlists, SHA/UUID negative features in the classifier, and same-line context fixed each class — the clean sample scores exactly 0, decoys kept.

**Accomplishments:** 100/100-risk messy paste → share-safe copy in one click → re-scan 0/100; unknown-format secret caught by ML with contributions shown; zero network requests enforced by CSP; web and CLI provably identical engine; CLI `--json` + exit codes ready for CI.

**What I learned:** AI safety tooling doesn't always need a bigger model — sometimes the meaningful AI application is a small explainable model running where the data already is, precisely so the data never leaves.

**What's next:** Browser extension that intercepts paste into AI chat boxes, screenshot OCR scanning, team policy files, more India-specific identifiers (EPIC, driving licence).

**Disclosure:** Original solo work, built Dec 25, 2026 for SLAY HACKS. All sample secrets are synthetic and fake. MIT licensed.

## Demo video script (~2 min)

- **0:00–0:15 Problem/who:** Title card (`thumbnail.html`). "Every day, developers paste logs into AI chats — with live keys inside. I'm Aman, this is SafeShare."
- **0:15–1:45 Working demo:** Messy sample loads: risk 100/100, verdict "Do not share yet", 14 findings. Click an Aadhaar finding — checksum-validated, "what this unlocks: identity fraud". Show "What the AI would learn" panel. Paste an unknown-format token — ML classifier flags it, feature contributions visible. Switch to clean sample — 0/100, "Safe to share", git SHA and UUID not flagged. Back to messy: Copy redacted, show placeholders; **paste the redacted copy back in — re-scan scores 0/100, "Safe to share"** (proof step, hold 3 seconds). Export .env.example. Run CLI `--json` on a file, exit code 1.
- **1:45–2:15 How built / next:** Architecture diagram. "Deterministic detectors plus on-device ML — no LLM call, because sending secrets to check for secrets defeats the purpose." Next: paste-intercept extension. End on title card.

## Screenshot checklist (annotated, 6)

1. Hero: headline + giant risk 100/100 + verdict. Caption: "14 leaks in one paste".
2. Findings rows: Aadhaar + API key with confidence/why/unlocks/fix. Caption: "Checksum-validated, explainable".
3. "What the AI would learn" panel. Caption: "Know what the model retains".
4. ML finding with feature contributions (paste unknown token first). Caption: "On-device ML catches unknown formats".
5. Clean sample 0/100, "Safe to share" — decoys-kept proof shot: git SHA, UUID, `your-api-key-here` and example.com visible in the paste, zero findings. Caption: "Decoys kept: SHAs and UUIDs not flagged".
6. Share-safe copy + export buttons in the rail. Caption: "GitHub / Discord / .env.example in one click".
7. Privacy boundary section + CSP line. Caption: "0 network requests — enforced by CSP, verify in DevTools".
Plus `thumbnail.html` screenshot as first image / video first frame, and `assets/hero.svg` as the repo banner.

## Submission checklist — deadline Dec 26, 2026 03:30 IST

- [ ] Record 2-min video per script (title card first frame)
- [ ] Take 7 screenshots per checklist
- [ ] Push redesign + `assets/hero.svg` — only on Aman's explicit word
- [ ] Devpost form from copy above; submit only on Aman's explicit word
- [ ] Verify no real secrets anywhere (samples are synthetic/fake)
