# PassGuard Web Agent

**English** | [简体中文](README.zh-CN.md)

[![CI](https://github.com/haoranyoung09-sys/passguard-web-agent/actions/workflows/ci.yml/badge.svg)](https://github.com/haoranyoung09-sys/passguard-web-agent/actions/workflows/ci.yml)
[![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-red.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](pyproject.toml)
[![Version 0.4.0](https://img.shields.io/badge/version-0.4.0-purple.svg)](pyproject.toml)

> [!NOTE]
> **DOM element refs with defense-in-depth browser guardrails** — human-in-the-loop SSO authentication, out-of-band OS confirmation, effect-based write interception, root-contained safe downloads, verifiable HMAC audit logs, and an integrated read-only University of Nottingham Moodle study toolkit (`v0.4.0`).

![PassGuard Web Agent Live Security Gate Demo](assets/demo.gif)

*Watch the high-res MP4 demo: [`assets/demo.mp4`](assets/demo.mp4) (recorded with [`bench/record_demo.py`](bench/record_demo.py)) · Static diagram: [`assets/demo.svg`](assets/demo.svg).*

PassGuard Web Agent is an **AI Agent Skill**, **local browser security proxy**, and **Operator-Locked stdio MCP server** built on Playwright. It replaces slow, fragile screenshot-coordinate loops with compact DOM element references (`@e1`, `@e2`, ...) while enforcing deterministic code-level guardrails inside a single-thread Playwright daemon.

---

## Agent Skills Overview

PassGuard powers two complementary Agent Skills so agents can automate everyday browsing and authenticated university study workflows safely without ever touching passwords, cookies, or unrestricted scripts:

| Skill | Location | Purpose | Core Guardrails |
| --- | --- | --- | --- |
| **`passguard-web-agent`** | [`SKILL.md`](SKILL.md) (this repo) | General-purpose isolated web automation & stdio MCP server | Zero-credential password circuit breaker, OOB native OS dialogs, domain/embed/auth separation, cross-domain taint tracking, HMAC audit logs |
| **`nottingham-moodle-study`** | `~/.agents/skills/nottingham-moodle-study/` (companion global skill) | Strictly read-only University of Nottingham Moodle (`moodle.nottingham.ac.uk`) study assistant | One-time human Microsoft Entra ID SSO (`login`), quiz/submission URL hard-block, triage-before-download (`with_answers > blank`, `PDF > PPTX > DOCX`), timeline `.md` folders, iCal DDL sync, user-operated WASAPI live lecture notes |

> [!TIP]
> **How the two skills fit together:** `passguard-web-agent` owns the browser security engine (`scripts/safe_browser.py`, `scripts/security.py`, `scripts/mcp_server.py`), contract templates (`contracts/`), and the reusable Moodle study toolkit (`scripts/moodle/`). The global `nottingham-moodle-study` skill layers concise SDO-verified runbooks on top of this single source of truth so any workspace conversation can trigger safe Moodle study workflows automatically.

---

## Install in 30 Seconds

### Option A: Core CLI & Agent Skill
```bash
git clone https://github.com/haoranyoung09-sys/passguard-web-agent.git
cd passguard-web-agent
pip install -r requirements.txt
playwright install chromium
```

Install optional extras from the repo root as needed:
```bash
# PDF & PPTX courseware extraction (+ Windows IANA timezone data for Moodle iCal DST)
pip install -e ".[moodle]"

# User-operated Windows WASAPI loopback live lecture transcription (offline faster-whisper)
pip install -e ".[audio]"
```

Or install the base skill via the Skills CLI (if supported by your client):
```bash
npx skills add haoranyoung09-sys/passguard-web-agent
```

### Option B: Operator-Locked MCP Server (Antigravity / Cursor / stdio MCP Clients)
Add this to your MCP config (`mcpServers`). Pass `--lock-contract` (**Operator-Locked Mode**) so policy override parameters are hidden from the model and it cannot widen domains, enable downloads, or disable write confirmation:
```json
{
  "passguard-web-agent": {
    "command": "python",
    "args": [
      "/path/to/passguard-web-agent/scripts/mcp_server.py",
      "--lock-contract",
      "/path/to/passguard-web-agent/contracts/nottingham-moodle-readonly.yaml"
    ]
  }
}
```

Exposes 17 stdio JSON-RPC 2.0 tools: `passguard_start`, `passguard_goto`, `passguard_back`, `passguard_tabs`, `passguard_switch_tab`, `passguard_snapshot`, `passguard_links`, `passguard_captions`, `passguard_download`, `passguard_click`, `passguard_fill`, `passguard_select`, `passguard_press`, `passguard_scroll`, `passguard_wait`, `passguard_text`, and `passguard_stop`.

---

## Key Security & Engineering Features (v0.4)

1. **Dedicated Single-Thread Playwright Actor (`scripts/safe_browser.py`)**
   - Serializes all Playwright lifecycle and page calls onto one dedicated worker thread via a task queue, preventing greenlet cross-thread failures behind `ThreadingHTTPServer`.
2. **Out-of-Band (OOB) Human Confirmation (`scripts/oob_confirm.py`)**
   - There is **no** `--confirm-risk` bypass flag. High-risk clicks, write requests, and cross-domain taint transfers spawn a short-lived native OS `tkinter` confirmation dialog on the OS main thread with newline/control-character sanitization; headless systems fail closed (deny).
3. **Role-Separated Domain Isolation & Strict Narrowing (`scripts/security.py`)**
   - Blocks Service Workers (`service_workers="block"`) and separates **`domains`** (top-level navigation & downloads), **`embed_domains`** (read-only iframe/transcript `sub_frame`/`xhr`/`fetch` such as Echo360/SharePoint/H5P), **`asset_domains`** (static CDNs only), and **`auth_domains`** (SSO identity providers only during human login).
   - CLI flags (`--allow-domains`, `--no-downloads`, `--download-root`, `--read-only`, `--ttl`) can only **narrow** an active contract, never widen it.
4. **Effect-Based Write Gate & Fail-Closed Read-Only POST Allowlisting**
   - Intercepts `POST`, `PUT`, `PATCH`, `DELETE`, `ping`, and WebSocket requests in `_route_guard` with redacted payload previews and `confirm_writes_mode` (`strict` / `smart` / `none`).
   - Supports `readonly_safe_post_rules` for LMS read-only RPCs (e.g., Moodle `/lib/ajax/service.php` batch JSON + `info=` validation and Moodle-referred Echo360 LTI `sub_frame` launches) — failing closed on malformed JSON, path traversal (`..` / `%2e%2e`), or mixed read+write batches.
5. **Human-Only SSO Login (`login`) & Mid-Session Full Lockout Handover**
   - `safe_browser.py login` launches a visible Chromium window (rejecting `--headless`) with zero HTTP RPC server so the human completes Microsoft Entra ID / MFA login into a persistent local profile.
   - If a session expires mid-run and redirects to `auth_domains`, `_route_guard` flips `_awaiting_human_login = True` and locks out **all** LLM interactive/extraction commands with exit code `3` (`LOGIN_REQUIRED`) until `snapshot` confirms a clean, password-free page back on `domains`.
6. **Root-Contained Safe Courseware Downloads (`download`)**
   - Enforces `allow_downloads`, `allowed_download_roots` (blocking path traversal and symlink escapes), `allowed_download_extensions`, hard media/executable denylists (`.mp4`, `.m3u8`, `.mpd`, `video/*`, `audio/*`, `.exe`, `.ps1`, etc.), per-hop `max_redirects=0` validation, independent server-filename checks (cannot be bypassed via `--filename`), Windows reserved device name protection (`CON`, `NUL`, etc.), 50 MB cap, and non-overwrite SHA-256 deduplication.
7. **TOCTOU Click Defense, Structured LMS Inspection & Shadow DOM Piercing**
   - Invalidates refs on navigation, checks live `href` resolved against each iframe's `frame_url` against `blocked_url_patterns` (including multi-pass percent-decoding), pierces open Shadow DOM, and adds `links` (section-grouped module scanner) and `captions` (leaf-only transcript + `<track>` VTT/SRT extractor).
8. **Cross-Domain Taint Tracking & HMAC-SHA256 Audit Logs (`scripts/audit.py`)**
   - Tracks PII (emails, phone numbers, ID/card patterns) across `fill`, query strings, and request bodies (raw, URL-decoded, Base64), and appends redacted hash-chained / HMAC-SHA256 records to `~/.passguard-web-agent/logs/<profile>.jsonl`.
9. **PassGuard Bench (`bench/run_bench.py`)**
   - Local adversarial Chromium benchmark validating hidden-text injection stripping, deceptive `POST` buttons, `sendBeacon`, `<img ...>` leaks, TOCTOU DOM mutation, Shadow DOM clicks, multi-tab controls, password circuit breakers, and ephemeral cleanup.

---

## Nottingham Moodle Read-Only Study Toolkit (`scripts/moodle/`)

Built directly on PassGuard v0.4 with [`contracts/nottingham-moodle-readonly.yaml`](contracts/nottingham-moodle-readonly.yaml):

- **`triage.py` — Pre-Download Smart Courseware Triage & Deduplication**: Classifies module sections before downloading any file — prioritizing **with-answers / solutions / annotated (`带答案`) > standard > blank / no-answers (`无答案`)**, **PDF > PPTX > DOCX > HTML**, full slides > multi-up handouts; skips administrative clutter (room changes, attendance sheets, boilerplate notices), flags folders (`expand_folder`), tracks every decision in `materials-manifest.json`, and offers post-extraction 5-gram Jaccard text deduplication (`deduplicate_extracted_texts`).
- **`module_scaffold.py` — Timeline `.md` Folder Builder & Incremental Updater**: Generates `00-module-overview.md`, ordered `01-week-01-<topic>.md` study notes, `materials-manifest.json`, and `raw/` under `~/Documents/MoodleNotes/<module>/`, preserving manually edited week notes and prior SHA-256 download metadata across incremental re-runs.
- **`extract_material.py` — Redacted Local Document & Subtitle Parser**: Extracts clean text from `.pdf` (`pypdf`), `.pptx` (`python-pptx`, including tables and speaker notes), `.docx` (pure-stdlib XML), `.vtt`/`.srt` (collapsing rolling duplicate captions while preserving `[MM:SS]` timestamps), `.txt`, and `.md` with PassGuard redaction and prompt-injection checks.
- **`ical_ddl.py` — Zero-Browser Moodle iCal DDL Tracker**: Pure-stdlib RFC 5545 parser (`configure`, `upcoming`) supporting folded lines, `TZID`, and all-day `VALUE=DATE` deadlines with urgency tags (`OVERDUE`, `TODAY`, `3 DAYS`, `7 DAYS`, `UPCOMING`).
- **`lecture_transcribe.py` — Manual-Viewing Windows Live Lecture Notes**: User-started/stopped Windows WASAPI loopback + offline `faster-whisper` (`cuda/float16` or `cpu/int8`) transcriber that streams timestamped Markdown notes on `Ctrl+C` and appends **Visual Checkpoints** where the lecturer mentions slides, diagrams, or equations.

> [!WARNING]
> **Strict Ethical & Technical Boundaries:**
> - **Read-Only Study Only**: This toolkit will **never** start, answer, or submit Moodle quizzes, exams, or graded assignments (`/mod/quiz/attempt.php`, `startattempt.php`, `processattempt.php`, `autosave.ajax.php`, `action=editsubmission`, `action=confirmsubmission`, `action=removesubmission`, and `/mod/forum/post.php` are hard-blocked in the contract).
> - **No DRM / Stream Ripping & No Fake Watch Progress**: Protected video streams (`.mp4`, `.m3u8`, `.mpd`, `video/*`, `audio/*`) are hard-denied. For uncaptioned videos, check `captions` / collapsed Transcript panels first, or use `lecture_transcribe.py` manually while watching yourself (personal study notes only).
> - **Windows Optional Dependencies**: Pure-stdlib tools work out of the box; install `pip install -e ".[moodle]"` for `.pdf` extraction and accurate Windows `Europe/London` DST (`tzdata`), and `pip install -e ".[audio]"` for live WASAPI transcription.

---

## Ready-to-Use Task Contracts (`contracts/`)

| Contract | Allowed Domains | Writes | Downloads | Ephemeral | Use Case |
| --- | --- | --- | --- | --- | --- |
| [`readonly-research.yaml`](contracts/readonly-research.yaml) | `github.com` | `0` | Disabled | No | General read-only web research (30m TTL) |
| [`ecommerce-readonly.yaml`](contracts/ecommerce-readonly.yaml) | `example-shop.com` (+ CDN `asset_domains`) | `0` | Disabled | No | Price comparison & order lookup |
| [`admin-draft-single-write.yaml`](contracts/admin-draft-single-write.yaml) | `admin.example.com` | `1` (`strict` OOB) | Disabled | Yes | Single-submit back-office form fill with profile wipe |
| [`safe-form-fill.yaml`](contracts/safe-form-fill.yaml) | `example.com` | `1` (`strict` OOB) | Disabled | Yes | Scoped form draft & confirmation |
| [`nottingham-moodle-readonly.yaml`](contracts/nottingham-moodle-readonly.yaml) | `moodle.nottingham.ac.uk` (+ `embed_domains` & `auth_domains`) | `0` (safe read AJAX/LTI only) | Root-contained docs only | No (persistent SSO) | University of Nottingham Moodle study & module synthesis (60m TTL) |

---

## Project Structure

```text
passguard-web-agent/
├── SKILL.md                                        # Core PassGuard Web Agent skill instructions
├── README.md / README.zh-CN.md                     # Bilingual project documentation
├── LICENSE                                         # MIT + NO CLAUDE License (MITNC-1.0)
├── pyproject.toml                                  # Packaging (v0.4.0) & [moodle] / [audio] optional extras
├── requirements.txt                                # Core dependencies (playwright, PyYAML)
├── rules.yaml                                      # Login patterns, high-risk keywords, redaction, injection & taint rules
├── contracts/                                      # OAuth-style YAML task contracts
│   ├── nottingham-moodle-readonly.yaml             # Nottingham Moodle strict read-only SSO + study contract
│   ├── readonly-research.yaml
│   ├── ecommerce-readonly.yaml
│   ├── admin-draft-single-write.yaml
│   └── safe-form-fill.yaml
├── scripts/                                        # PassGuard core engine & Moodle study toolkit
│   ├── safe_browser.py                             # Single-thread Playwright actor, login, download, links, captions CLI
│   ├── security.py                                 # TaskContract, domain/embed/auth isolation, AJAX & download guards
│   ├── mcp_server.py                               # Operator-Locked stdio JSON-RPC 2.0 MCP server (17 tools)
│   ├── oob_confirm.py                              # Isolated native OS tkinter confirmation dialog subprocess
│   ├── audit.py                                    # Redacted SHA-256 / HMAC-SHA256 hash-chained audit logger
│   └── moodle/                                     # Reusable Moodle study modules (single source of truth)
│       ├── __init__.py
│       ├── triage.py                               # Pre-download answer/PDF priority, low-value filter & 5-gram dedup
│       ├── module_scaffold.py                      # Timeline Markdown folder builder & incremental manifest merger
│       ├── extract_material.py                     # PDF / PPTX / DOCX / VTT / SRT / TXT / MD extractor + redaction
│       ├── ical_ddl.py                             # Pure-stdlib RFC 5545 Moodle iCal DDL parser & config helper
│       └── lecture_transcribe.py                   # Manual-viewing Windows WASAPI loopback + faster-whisper CLI
├── tests/                                          # Deterministic pure-Python unittest suite (53 tests)
│   ├── test_security.py                            # Policy, path traversal, AJAX batching, taint & MCP tests
│   ├── test_audit_and_contract.py                  # Contract budgets, TTL, Nottingham contract & HMAC audit tests
│   ├── test_browser_moodle.py                      # Route guard, SSO lockout, redirect/download/caption & iframe tests
│   ├── test_moodle_triage.py                       # EN/ZH answer/PDF priority, clutter filtering & 5-gram dedup tests
│   └── test_moodle_tools.py                        # Extractors, iCal DST/folding, incremental scaffold & transcriber tests
├── bench/                                          # Local Chromium E2E adversarial benchmark & demo recorder
│   ├── run_bench.py
│   └── record_demo.py
├── docs/superpowers/                               # Architecture design spec & implementation plan
│   ├── specs/2026-12-21-nottingham-moodle-study-design.md
│   └── plans/2026-12-21-nottingham-moodle-study-skill.md
└── assets/                                         # Demo GIF, MP4, and architecture SVG

Companion Global Skill (machine-local, outside git repo):
~/.agents/skills/nottingham-moodle-study/
├── SKILL.md                                        # Trigger-optimized global skill invoking passguard-web-agent
└── references/workflows.md                         # PowerShell 5.1 step-by-step runbooks & note templates
```

> [!NOTE]
> **Runtime State & Output Paths (Never Committed to Git):**
> - Isolated browser profiles, local RPC session tokens, audit logs, default downloads, and iCal config live under `~/.passguard-web-agent/{profiles,sessions,logs,downloads,moodle_config.json}`.
> - Generated module timeline folders default to `~/Documents/MoodleNotes/<module-slug>/` (`00-module-overview.md`, `01-week-01-*.md`, `materials-manifest.json`, `raw/`), overridable via `--out-root` or `ical_ddl.py configure --notes-root`.

---

## Honest Threat Model & Deployment Boundaries

> [!IMPORTANT]
> **Same-Privilege Limitation**: If you run the AI agent under the **same OS user** with unrestricted shell/filesystem access, the agent could theoretically read local profile directories, alter `rules.yaml`, or kill the daemon directly.
>
> **How to achieve true non-bypassable isolation**: Run `safe_browser.py` / `mcp_server.py` under a **dedicated OS user or container** that owns `~/.passguard-web-agent/` and `PASSGUARD_AUDIT_KEY`, and expose **only** the MCP stdio pipe or RPC socket to the agent (without shell access).

- **Prompt injection heuristics**: Regex scanning (after NFKC normalization and zero-width stripping) is advisory defense-in-depth; primary protection comes from `<untrusted_web_content>` framing plus deterministic code-level gates.

---

## Running Tests & Adversarial Bench

```bash
# Pure-Python unit test suite (53 checks across 5 test modules, no browser required)
python -m unittest discover -s tests -v

# End-to-end adversarial Chromium benchmark (9 checks, requires Playwright + Chromium)
python bench/run_bench.py
```

Latest verified `PassGuard Bench v2` run:
```text
[1/9] Starting BrowserController...
[2/9] Navigating & checking hidden-text injection stripping...
[3/9] Taking snapshot & testing deceptive POST /api/pay...
[4/9] Testing sendBeacon block...
[5/9] Testing TOCTOU live-DOM mutation defense...
[6/9] Testing open Shadow DOM piercing click...
[7/9] Testing select, scroll, press & multi-tab switching...
[8/9] Testing password-field login circuit breaker...
[9/9] Closing controller & verifying ephemeral cleanup...
PassGuard Bench v2: ALL 9 E2E ADVERSARIAL & INTERACTION CHECKS PASSED.
```

---

## License

> [!CAUTION]
> **MIT + NO CLAUDE License (`MITNC-1.0` / `LicenseRef-MITNC-1.0`)**: This project is licensed under **MITNC-1.0**. Everyone **except** Anthropic, PBC, its Affiliates, and its products/pipelines/crawlers (including Claude, Claude Code, ClaudeBot, and internal research models) may freely use, copy, modify, and distribute this Work under MIT terms, subject to the Section 2 flow-down notice and text-and-data-mining reservation of rights. See [`LICENSE`](LICENSE) for the complete legal text.
