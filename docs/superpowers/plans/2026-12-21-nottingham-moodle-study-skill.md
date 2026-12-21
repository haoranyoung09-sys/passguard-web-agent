# Nottingham Moodle Read-Only Study Skill & PassGuard Toolkit Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use `superpowers:subagent-driven-development` (recommended) or `superpowers:executing-plans` to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Upgrade `passguard-web-agent` with deterministic SSO handover, read-only Moodle AJAX allowlisting, quiz-endpoint blocking, safe courseware downloads, and module/caption extraction, then build the Moodle study toolkit (smart courseware triage, document extraction, iCal DDL tracking, timeline Markdown folder builder, and manual-viewing local WASAPI/Whisper live transcription) and a TDD-verified global Antigravity skill `nottingham-moodle-study`.

**Architecture:** All executable Python logic lives inside `passguard-web-agent` (`scripts/security.py`, `scripts/safe_browser.py`, `scripts/mcp_server.py`, and `scripts/moodle/`) under a single `unittest` suite, while the global skill in `C:\Users\PC\.agents\skills\nottingham-moodle-study\` provides SDO-optimized instructions and workflow runbooks invoking that single source of truth via `PASSGUARD_REPO`. Security invariants (domain separation, quiz blocking, fail-closed AJAX validation, download root containment, and mid-session SSO lockout) are enforced in daemon code rather than prompt instructions.

**Tech Stack:** Python 3.11+, Playwright, PyYAML, `unittest` (stdlib), `pypdf` + `python-pptx` (optional `[moodle]`), `pyaudiowpatch` + `faster-whisper` (optional `[audio]`), pure-stdlib RFC 5545 iCal & DOCX/VTT/SRT parsers.

**Spec:** `docs/superpowers/specs/2026-12-21-nottingham-moodle-study-design.md`

## Global Constraints

- OS & Shell: Windows with PowerShell 5.1; all paths must handle Windows path separators and UTF-8 encoding cleanly (`encoding="utf-8"`).
- Python floor: `>=3.10` (local environment runs Python 3.11.9 with Playwright and `python-pptx` installed).
- Language policy (`aim-common-rules`): All source code, code comments, docstrings, test names, and suggested commit messages MUST be in American English; user-facing note templates may include bilingual CN/EN headings.
- Git safety (`aim-common-rules`): NEVER run `git commit`, `git push`, or `gh` CLI automatically; suggest a Conventional Commit message (`<=50` chars, American English) at completion instead.
- Ethical & security anti-goals: Never automate quiz/assessment answers or submissions, never auto-play/fake mandatory video completion, never download/rip streaming media (`.mp4`, `.m3u8`, `.mpd`, `.ts`, `.webm`, `video/*`, `audio/*`), never touch passwords/2FA codes, never widen loaded contracts via CLI/MCP flags.
- Graceful optional dependencies: All core Moodle browsing, triage, iCal, scaffold, DOCX/VTT/SRT extraction, and unit tests MUST pass without `pyaudiowpatch` or `faster-whisper` installed; PDF extraction warns/fails cleanly if `pypdf` is missing.
- TDD & Verification: Every production behavior requires a failing `unittest` first (RED -> GREEN -> REFACTOR), and full `python -m unittest discover -s tests -v` must stay green after every task.

## Review Focus

1. **Batched Moodle AJAX POST mixing read + write methods**: A `POST /lib/ajax/service.php` whose JSON array mixes an allowed read method (`core_session_touch`) with a write/quiz method (`mod_quiz_save_attempt`) MUST fail closed and be blocked (`Task 1`, `test_readonly_safe_post_rejects_mixed_or_malformed_batch`).
2. **Download redirect escape, MIME spoofing, and root traversal**: A download URL that redirects outside `domains`, returns `video/mp4` on a `.pdf` path, supplies `Content-Disposition: filename="../../evil.md"`, or targets an `--out` path outside `allowed_download_roots` MUST be rejected, and an existing file with different content MUST never be silently overwritten (`Task 2`, `test_download_guardrails_block_escape_spoof_and_overwrite`).
3. **Cross-format answer priority vs PDF priority & boilerplate filtering**: A section containing `(No Answers).pdf`, `(With Solutions).pptx`, `(4 slides per page handout).pdf`, and `Welcome & Room Change Notice.pdf` MUST pick ONLY `(With Solutions).pptx`, record exact skip reasons for all losers, and filter out administrative noise (`Task 3`, `test_triage_prefers_answers_over_pdf_and_filters_noise`).
4. **Incremental module scaffold preservation & real-world RFC 5545 iCal quirks**: Re-running `module_scaffold.py` when a new week arrives MUST preserve manually edited earlier week `.md` files untouched, and `ical_ddl.py` MUST parse CRLF folded lines, `TZID=Europe/London`, and `VALUE=DATE` all-day events cleanly (`Task 4` & `Task 5`, `test_ical_parses_folded_tzid_and_all_day_events` and `test_scaffold_incremental_preserves_edited_weeks`).
5. **Missing optional audio deps & interrupted live transcription flush**: Invoking `lecture_transcribe.py` without `pyaudiowpatch`/`faster-whisper` MUST return a clean non-traceback install hint without breaking other modules, and stopping a live capture mid-session MUST flush captured lines plus Visual Checkpoints (`on this slide`, `this diagram`) to UTF-8 Markdown (`Task 6`, `test_transcriber_missing_deps_and_interrupt_flush`).

---

### Task 1: PassGuard Security Policy & Nottingham Read-Only Contract

**Files:**
- Modify: `scripts/security.py`
- Modify: `rules.yaml`
- Modify: `pyproject.toml`
- Create: `contracts/nottingham-moodle-readonly.yaml`
- Modify: `tests/test_security.py`
- Modify: `tests/test_audit_and_contract.py`

**Interfaces:**
- Produces in `scripts/security.py`:
  - `ReadonlyPostRule(host_suffix: str, path_prefix: str, allowed_methods: list[str], resource_types: list[str], require_referer_domains: list[str], allow_lti_launch: bool)`
  - `TaskContract` new fields: `embed_domains: list[str]`, `auth_domains: list[str]`, `auth_callback_paths: list[str]`, `blocked_url_patterns: list[str]`, `readonly_safe_post_rules: list[ReadonlyPostRule]`, `allow_downloads: bool`, `allowed_download_extensions: list[str]`, `allowed_download_roots: list[str]`
  - `is_blocked_url(url: str, patterns: Iterable[str]) -> bool`
  - `is_auth_callback_url(url: str, callback_paths: Iterable[str]) -> bool`
  - `is_readonly_safe_post(url: str, method: str, resource_type: str, post_data: str | None, referer: str | None, contract: TaskContract) -> bool`
  - `is_download_path_allowed(target_dir: Path, allowed_roots: Iterable[str]) -> bool`
  - `is_download_file_allowed(filename: str, content_type: str, allowed_extensions: Iterable[str]) -> tuple[bool, str]`
  - `narrow_download_roots(contract_roots: list[str], cli_roots: list[str]) -> list[str]`

- [ ] **Step 1: Write failing unit tests for new contract fields, URL blocking, safe POST validation, download validation, and narrowing**

Add tests to `tests/test_security.py` and `tests/test_audit_and_contract.py` covering:
- `test_nottingham_contract_loads_with_strict_guardrails`: loads `contracts/nottingham-moodle-readonly.yaml`, asserts `domains == ["moodle.nottingham.ac.uk"]`, `max_write_requests == 0`, `"write" not in contract.allow`, `allow_downloads is True`, `"/mod/quiz/attempt.php" in contract.blocked_url_patterns`, `"echo360.org.uk" in contract.embed_domains`, `"login.microsoftonline.com" in contract.auth_domains`.
- `test_blocked_url_and_quiz_high_risk_keywords`: verifies `is_blocked_url` blocks `/mod/quiz/attempt.php?attempt=5`, `/mod/quiz/processattempt.php`, `/mod/assign/view.php?id=1&action=editsubmission`, allows `/mod/quiz/view.php?id=99` (deadline view only); verifies `match_high_risk_keyword` flags `"Attempt quiz"`, `"Submit all and finish"`, `"Add submission"`.
- `test_readonly_safe_post_allows_read_ajax_and_lti_launch`: verifies `is_readonly_safe_post` returns `True` for `POST https://moodle.nottingham.ac.uk/lib/ajax/service.php?info=core_course_get_enrolled_courses_by_timeline_classification` with matching JSON batch, and returns `True` for `POST https://echo360.org.uk/lti/abc` with `resource_type="sub_frame"` and `referer="https://moodle.nottingham.ac.uk/mod/lti/launch.php"`.
- `test_readonly_safe_post_rejects_mixed_or_malformed_batch`: verifies `is_readonly_safe_post` returns `False` for: (a) mixed batch `[core_session_touch, mod_quiz_save_attempt]`, (b) invalid JSON or empty body, (c) mismatched `info=` query containing `core_completion_update`, (d) LTI launch missing `moodle.nottingham.ac.uk` referer or using `resource_type="xhr"`.
- `test_download_extension_mime_and_root_validation`: verifies `is_download_file_allowed` allows `("slides.pdf", "application/pdf")` and `("notes.pptx", "application/vnd.openxmlformats-officedocument.presentationml.presentation")`, rejects `("lecture.mp4", "video/mp4")`, `("fake.pdf", "video/mp4")`, `("run.ps1", "text/plain")`, `("stream.m3u8", "application/vnd.apple.mpegurl")`; verifies `is_download_path_allowed` accepts subdirectories inside allowed root and rejects parent/sibling escape paths.

- [ ] **Step 2: Run tests to verify they fail**

Run: `python -m unittest tests.test_security tests.test_audit_and_contract -v`
Expected: FAIL (`ImportError` / missing functions and contract file).

- [ ] **Step 3: Implement contract extensions in `scripts/security.py`, update `rules.yaml`, create `contracts/nottingham-moodle-readonly.yaml`, and add optional extras to `pyproject.toml`**

- Implement `ReadonlyPostRule`, extended `TaskContract.from_yaml`, `is_blocked_url`, `is_auth_callback_url`, `is_readonly_safe_post` (using `fnmatch.fnmatchcase` on lowercase method names, fail-closed on malformed JSON or empty list), `is_download_path_allowed` (resolving paths with `Path.expanduser().resolve()` and `is_relative_to`), `is_download_file_allowed` (hard media/executable denylist + MIME prefix block + extension allowlist), and `narrow_download_roots`.
- Update `rules.yaml`: add `/auth/oidc`, `/auth/shibboleth`, `/shibboleth.sso` to `login_url_patterns` and quiz/submission phrases (`attempt quiz`, `re-attempt quiz`, `finish attempt`, `submit all and finish`, `add submission`, `submit assignment`, `开始测验`, `提交测验`) to `high_risk_keywords`.
- Create `contracts/nottingham-moodle-readonly.yaml` verbatim from spec Section 5.1.A.
- Add `[project.optional-dependencies]` (`moodle`, `audio`) to `pyproject.toml`.

- [ ] **Step 4: Run full test suite to verify green**

Run: `python -m unittest discover -s tests -v`
Expected: PASS (0 failures, 0 errors).

---

### Task 2: PassGuard Browser Engine Upgrades (`login`, SSO Handover, `download`, `links`, `captions`, MCP)

**Files:**
- Modify: `scripts/safe_browser.py`
- Modify: `scripts/mcp_server.py`
- Create: `tests/test_browser_moodle.py`

**Interfaces:**
- Consumes from Task 1: `TaskContract` extended fields, `is_blocked_url`, `is_auth_callback_url`, `is_readonly_safe_post`, `is_download_path_allowed`, `is_download_file_allowed`, `narrow_download_roots`.
- Produces in `scripts/safe_browser.py`:
  - CLI subcommands: `login`, `download`, `links`, `captions`, plus `--no-downloads` and `--download-root` narrowing flags on `start` (rejects any flag trying to widen contract downloads or roots).
  - HTTP daemon endpoints: `/download`, `/links`, `/captions`.
  - `BrowserController` methods: `_op_download(url: str, ref: str, out_dir: str, filename: str)`, `_op_links()`, `_op_captions()`, `_awaiting_human_login: bool` state machine, `_sanitize_download_filename(name: str) -> str`, `_resolve_non_overwriting_path(out_dir: Path, filename: str, content_bytes: bytes) -> tuple[Path, bool]`.
- Produces in `scripts/mcp_server.py`:
  - Tools: `passguard_links`, `passguard_captions`, `passguard_download` (respecting `--lock-contract` and `allowed_download_roots`).

- [ ] **Step 1: Write failing tests in `tests/test_browser_moodle.py`**

Write unit tests using lightweight fake Playwright `Route` / `Request` / `Page` / `Context` objects (no live network) covering:
- `test_route_guard_domain_separation_and_blocked_urls`: verifies `_route_guard` allows `moodle.nottingham.ac.uk` document, allows `echo360.org.uk` `sub_frame` & `xhr` (`embed_domains`), aborts `echo360.org.uk` top-level `goto`, aborts `evil.com`, aborts `/mod/quiz/attempt.php`, allows safe Moodle read-only AJAX POST and Moodle-referred Echo360 LTI POST, aborts quiz/unknown POST.
- `test_mid_session_sso_redirect_locks_all_llm_ops_until_snapshot_recovers`: verifies a main-frame navigation redirect to `login.microsoftonline.com` flips `_awaiting_human_login = True`, allows SSO POSTs to `auth_domains` and `auth_callback_paths`, rejects `goto`/`click`/`text`/`links`/`captions`/`download` with `code == 3` (`LOGIN_REQUIRED`), and clears `_awaiting_human_login` once `snapshot` sees `https://moodle.nottingham.ac.uk/my/` with 0 password fields.
- `test_click_blocks_anchor_href_matching_blocked_url_pattern`: verifies `_click_locator` checks live `href` and denies clicking a link to `/mod/quiz/startattempt.php` with `code == 2`.
- `test_download_guardrails_block_escape_spoof_and_overwrite`: verifies `_op_download` (a) rejects `--out` outside `allowed_download_roots` (`code == 2`), (b) rejects redirect to external host or `embed_domains`, (c) rejects `video/mp4` spoofed as `.pdf`, (d) sanitizes `Content-Disposition: filename="../../evil.md"` safely, (e) reuses identical SHA-256 file (`reused: True`) and appends `-1` suffix instead of overwriting different bytes, (f) writes valid `.pdf` inside allowed root and logs SHA-256 to audit log.
- `test_links_and_captions_wrap_untrusted_and_redact`: verifies `_op_links` returns section-grouped JSON wrapped/sanitized with redaction & prompt-injection detection, and `_op_captions` extracts frame/track caption text or returns `{found: False, hint: ...}`.
- `test_mcp_server_exposes_new_moodle_tools_in_locked_mode`: verifies `build_tools(locked_contract=nottingham_contract)` exposes `passguard_links`, `passguard_captions`, `passguard_download` while keeping `passguard_start` properties strictly `{profile}`.

- [ ] **Step 2: Run tests to verify they fail**

Run: `python -m unittest tests.test_browser_moodle -v`
Expected: FAIL (`AttributeError` / missing methods and endpoints).

- [ ] **Step 3: Implement upgrades in `scripts/safe_browser.py` and `scripts/mcp_server.py`**

- Update `BrowserController`:
  - Launch persistent context with `accept_downloads=self.contract.allow_downloads`.
  - Add `self._awaiting_human_login = False` and `_require_not_awaiting_login()` gate across all interactive/extraction ops except `snapshot`, `tabs`, and `stop`.
  - Update `_route_guard`: enforce `blocked_url_patterns` first, handle top-level main-frame redirect to `auth_domains` -> `_awaiting_human_login = True`, enforce `domains` vs `embed_domains` (`sub_frame`/`xhr`/`fetch`/assets) vs `asset_domains` (assets only) vs `auth_domains` (only while `_awaiting_human_login` or `login` mode), allow SSO POSTs during `_awaiting_human_login` strictly on `auth_domains` + `auth_callback_paths`, allow `is_readonly_safe_post` in read-only mode.
  - Update `_op_goto` and `_click_locator`: enforce `blocked_url_patterns`, check anchor `href` in `LIVE_ELEMENT_META_JS`, and return `code: 3` immediately if navigation triggered `_awaiting_human_login` or landed on `auth_domains` / `login_url_patterns`.
  - Implement `cmd_login`: visible persistent browser only (rejects `--headless`), no RPC server, route guard restricted to `domains + auth_domains + asset_domains` and `blocked_url_patterns`, polls until authenticated non-login page on `domains` with 0 password fields, flushes 2s, audits `human_login_ok`, exits with JSON result.
  - Implement `_op_download`, `_op_links` (extracting Moodle 4.x `li.section.course-section` / fallback heading structure with activity types), and `_op_captions` (extracting `<track>` VTT/SRT from allowlisted frames + visible transcript panels across Echo360/Stream/Panopto/H5P).
  - Add `--no-downloads` narrowing flag to `_add_session_flags` and `_build_contract_from_args`.
- Update `scripts/mcp_server.py` with `passguard_links`, `passguard_captions`, and `passguard_download`.

- [ ] **Step 4: Run full test suite to verify green**

Run: `python -m unittest discover -s tests -v`
Expected: PASS (all existing + new browser tests pass).

---

### Task 3: Smart Courseware Triage, Deduplication & Manifest Engine

**Files:**
- Create: `scripts/moodle/__init__.py`
- Create: `scripts/moodle/triage.py`
- Create: `tests/test_moodle_triage.py`

**Interfaces:**
- Produces in `scripts/moodle/triage.py`:
  - `normalize_canonical_key(title: str, href: str = "") -> str`
  - `classify_answer_tier(title: str, href: str = "") -> str` (`"with_answers" | "neutral" | "no_answers"`)
  - `classify_format_kind(title: str, href: str = "", activity_type: str = "") -> str` (`"pdf" | "pptx" | "docx" | "text" | "web_page" | "folder" | "media" | "quiz" | "archive" | "unknown"`)
  - `classify_low_value(title: str, href: str = "", activity_type: str = "") -> str | None` (returns skip reason string or `None`)
  - `triage_module_sections(sections: list[dict[str, Any]]) -> dict[str, Any]` (returns normalized manifest structure with `sections`, `items`, `stats`)
  - `deduplicate_extracted_texts(items: list[dict[str, Any]], threshold: float = 0.85) -> list[dict[str, Any]]` (5-gram Jaccard dedup within each section)
  - CLI entrypoint: `python scripts/moodle/triage.py --input <links.json> [--output <manifest.json>]`

- [ ] **Step 1: Write failing tests in `tests/test_moodle_triage.py`**

Write deterministic tests covering:
- `test_triage_prefers_answers_over_pdf_and_filters_noise`: section has `Week 3 Workshop - Case Study (No Answers).pdf`, `Week 3 Workshop - Case Study (With Solutions).pptx`, `Week 3 Workshop - Case Study (4 slides per page handout).pdf`, and `Week 3 Welcome & Room Change Notice.pdf`. Asserts ONLY `(With Solutions).pptx` is `selected`, the no-answers PDF is `skipped_no_answers_superseded` with `superseded_by` pointing to winner, the handout PDF is `skipped_format_duplicate` (or `skipped_no_answers_superseded`), and room-change PDF is `skipped_low_value`.
- `test_triage_prefers_pdf_over_pptx_and_docx_for_same_content`: `Lecture 04 Trees.pptx`, `Lec 4 - Trees.pdf`, `Lecture 4 Trees (Accessible Handout).pdf`, and `Lecture 4 Trees.docx` group to the same canonical key and pick ONLY `Lec 4 - Trees.pdf`.
- `test_triage_supports_chinese_answer_markers_and_expands_folders`: `案例分析-空白版.pdf` vs `案例分析-带答案.pdf` picks `带答案`; Moodle `/mod/folder/` activity is marked `expand_folder`; `/mod/quiz/` is marked `skipped_quiz_assessment`; video links are marked `skipped_video_no_download`.
- `test_post_extraction_content_deduplication_catches_renamed_copies`: two differently named files (`TopicA_v1.pdf` and `Final_Review_Deck.pptx`) with >90% overlapping text in the same section keep only the PDF and mark the PPTX `skipped_content_duplicate`.

- [ ] **Step 2: Run tests to verify they fail**

Run: `python -m unittest tests.test_moodle_triage -v`
Expected: FAIL (`ModuleNotFoundError: No module named 'moodle'`).

- [ ] **Step 3: Implement `scripts/moodle/__init__.py` and `scripts/moodle/triage.py`**

Implement clean, modular EN+ZH classifiers, canonical title normalization (handling `lec`/`lecture`/`wk`/`week`, leading zeros, format tags, layout tags, answer markers), deterministic priority scoring (`answer_tier` > `format_priority` > `layout_penalty`), section-scoped 5-gram Jaccard text deduplication, and JSON CLI I/O.

- [ ] **Step 4: Run full test suite to verify green**

Run: `python -m unittest discover -s tests -v`
Expected: PASS.

---

### Task 4: Local Material Extractor & Pure-Stdlib Moodle iCal DDL Tracker

**Files:**
- Create: `scripts/moodle/extract_material.py`
- Create: `scripts/moodle/ical_ddl.py`
- Create: `tests/test_moodle_tools.py`

**Interfaces:**
- Produces in `scripts/moodle/extract_material.py`:
  - `extract_file(path: Path, max_chars: int = 60000) -> dict[str, Any]` (returns `{ok, path, kind, text, warnings, char_count, page_or_slide_count}`)
  - `parse_vtt_or_srt(raw: str) -> str` (collapses rolling duplicate caption lines, preserves `[MM:SS]` timestamps)
  - `extract_docx_stdlib(path: Path) -> str`
  - CLI: `python scripts/moodle/extract_material.py <path> [--json] [--max-chars 60000]`
- Produces in `scripts/moodle/ical_ddl.py`:
  - `parse_ics_events(ics_text: str) -> list[dict[str, Any]]`
  - `filter_upcoming_events(events: list[dict[str, Any]], now: datetime, days: int = 14, course: str = "") -> list[dict[str, Any]]`
  - `format_deadlines_markdown(events: list[dict[str, Any]]) -> str`
  - `load_moodle_config(config_path: Path | None = None) -> dict[str, Any]`
  - `save_moodle_config(updates: dict[str, Any], config_path: Path | None = None) -> Path`
  - CLI: `python scripts/moodle/ical_ddl.py configure --ical-url <url>` / `upcoming [--days 14] [--course <str>] [--ics-file <path>] [--format markdown|json]`

- [ ] **Step 1: Write failing tests in `tests/test_moodle_tools.py`**

Write deterministic tests covering:
- `test_extract_pptx_docx_vtt_srt_and_txt`: generates real temp `.pptx` (via `python-pptx`, including speaker notes), minimal valid `.docx` (zip + `word/document.xml`), `.vtt` with rolling duplicate cues, `.srt`, and `.md`, verifying extracted text, `[Slide 1]` / `[MM:SS]` markers, and duplicate caption collapsing.
- `test_extract_pdf_graceful_or_real`: if `pypdf` is installed tests real minimal PDF extraction; otherwise verifies clean structured error recommending `pip install pypdf`.
- `test_ical_parses_folded_tzid_and_all_day_events`: parses RFC 5545 sample with CRLF line folding, `DTSTART;TZID=Europe/London:20261224T150000`, `DTSTART;VALUE=DATE:20261226`, UTC `20261222T235900Z`, `CATEGORIES:COMP2001`, verifies chronological sorting, course filtering, urgency labels (`TODAY`, `3 DAYS`, `7 DAYS`, `UPCOMING`), and Markdown table rendering.
- `test_moodle_config_roundtrip`: verifies `save_moodle_config` / `load_moodle_config` stores `ical_url` and `notes_root` in temp config path without touching repo files.

- [ ] **Step 2: Run tests to verify they fail**

Run: `python -m unittest tests.test_moodle_tools -v`
Expected: FAIL (`ModuleNotFoundError`).

- [ ] **Step 3: Implement `scripts/moodle/extract_material.py` and `scripts/moodle/ical_ddl.py`**

- `extract_material.py`: supports `.pdf` (via `pypdf`, warning on low-text scanned pages), `.pptx` (via `python-pptx` including tables & notes), `.docx` (pure-stdlib XML fallback), `.vtt`/`.srt` (clean cue collapsing), `.txt`/`.md`. Applies PassGuard `redact_text` on extracted output.
- `ical_ddl.py`: pure-stdlib RFC 5545 line unfolding (`\r\n ` / `\n\t`), `VEVENT` parsing, timezone-aware `datetime` normalization using stdlib `zoneinfo` + UTC fallback, config stored at `~/.passguard-web-agent/moodle_config.json`, `MOODLE_ICAL_URL` env var support.

- [ ] **Step 4: Run full test suite to verify green**

Run: `python -m unittest discover -s tests -v`
Expected: PASS.

---

### Task 5: Timeline Module Folder Scaffold & Incremental Updater

**Files:**
- Create: `scripts/moodle/module_scaffold.py`
- Modify: `tests/test_moodle_tools.py`

**Interfaces:**
- Consumes from Task 3: manifest format produced by `triage_module_sections`.
- Produces in `scripts/moodle/module_scaffold.py`:
  - `slugify_segment(name: str, max_len: int = 48) -> str` (ASCII + CJK-safe Windows filename sanitizer)
  - `scaffold_module_folder(manifest: dict[str, Any], out_root: Path, module_name: str, deadlines: list[dict[str, Any]] | None = None, force: bool = False) -> dict[str, Any]`
  - CLI: `python scripts/moodle/module_scaffold.py --manifest <manifest.json> --module <name> [--out-root <dir>] [--deadlines <json>] [--force]`

- [ ] **Step 1: Write failing tests in `tests/test_moodle_tools.py`**

Add tests covering:
- `test_scaffold_creates_timeline_folder_overview_manifest_and_raw`: verifies creation of `<out_root>/<ModuleSlug>/00-module-overview.md`, `01-week-01-*.md`, `02-week-02-*.md`, `materials-manifest.json`, and `raw/`, with overview linking to every section file and listing triage counts (selected vs skipped).
- `test_scaffold_incremental_preserves_edited_weeks`: modifies `01-week-01-*.md` with custom student notes, runs `scaffold_module_folder` again with an added Week 3 in manifest, asserts Week 1 custom text is 100% preserved, `03-week-03-*.md` is created, `00-module-overview.md` links all 3 weeks, and `materials-manifest.json` merges prior download metadata without losing entries.

- [ ] **Step 2: Run tests to verify they fail**

Run: `python -m unittest tests.test_moodle_tools -v`
Expected: FAIL (`ModuleNotFoundError: No module named 'moodle.module_scaffold'`).

- [ ] **Step 3: Implement `scripts/moodle/module_scaffold.py`**

Implement clean Windows-safe slugifier (stripping reserved chars `<>:"/\|?*`), timeline numbering (`01-`, `02-`, ...), Markdown templates for `00-module-overview.md` and per-week `.md` files (with adopted vs skipped materials tables and study note sections), and incremental manifest merge preserving existing week files unless `--force` is passed.

- [ ] **Step 4: Run full test suite to verify green**

Run: `python -m unittest discover -s tests -v`
Expected: PASS.

---

### Task 6: Manual-Viewing Windows Live Lecture Transcriber

**Files:**
- Create: `scripts/moodle/lecture_transcribe.py`
- Modify: `tests/test_moodle_tools.py`

**Interfaces:**
- Produces in `scripts/moodle/lecture_transcribe.py`:
  - `detect_visual_cues(text: str) -> list[str]` (detects `"on this slide"`, `"as you can see"`, `"this diagram"`, `"this graph"`, `"this figure"`, `"this equation"`, `"on the board"`, `"look at the screen"`, `"shown here"`, `"如图所示"`, `"看这张图"`, `"这个公式"`)
  - `format_timestamp(seconds: float) -> str` (`MM:SS` or `HH:MM:SS`)
  - `TranscriptWriter(output_path: Path, course: str, title: str, model_name: str)` with `write_header()`, `append_segment(start_s: float, text: str)`, `finalize()` (appends Visual Checkpoints footer)
  - `check_audio_dependencies() -> tuple[bool, str]` (graceful missing-package guidance)
  - `select_whisper_device() -> tuple[str, str]` (`("cuda", "float16")` if CUDA available, else `("cpu", "int8")`)
  - CLI: `python scripts/moodle/lecture_transcribe.py list-devices` / `record --course <slug> --title <title> [--out <dir>] [--device <idx>] [--model base] [--language en] [--chunk-seconds 15]`

- [ ] **Step 1: Write failing tests in `tests/test_moodle_tools.py`**

Add deterministic tests covering:
- `test_transcriber_missing_deps_and_interrupt_flush`: verifies `check_audio_dependencies()` returns actionable `pip install` message when optional libs are absent (using mock importer), and verifies `TranscriptWriter` writes UTF-8 header, flushes streamed segments immediately, detects visual cues (`"as you can see on this slide"`, `"look at this diagram"`), and writes the Visual Checkpoints footer on `finalize()` (simulating `KeyboardInterrupt` cleanup).
- `test_transcriber_cli_list_devices_handles_missing_deps_cleanly`: invokes `lecture_transcribe.py list-devices` via subprocess when `pyaudiowpatch` is absent and verifies clean message + non-zero exit without Python traceback.

- [ ] **Step 2: Run tests to verify they fail**

Run: `python -m unittest tests.test_moodle_tools -v`
Expected: FAIL (`ModuleNotFoundError`).

- [ ] **Step 3: Implement `scripts/moodle/lecture_transcribe.py`**

Implement:
- Graceful lazy imports for `pyaudiowpatch` and `faster_whisper`.
- Windows WASAPI loopback device discovery (`get_default_wasapi_loopback()` + `--device <index>` override).
- Rolling WAV chunk capture (`chunk_seconds`, default 15s) -> `faster-whisper` transcription with `vad_filter=True` -> live flushed `TranscriptWriter` output -> clean `KeyboardInterrupt` handler calling `finalize()` and deleting temp WAV chunks.
- Explicit personal-study-only header notice (zero browser/playback automation).

- [ ] **Step 4: Run full test suite to verify green**

Run: `python -m unittest discover -s tests -v`
Expected: PASS.

---

### Task 7: Global `nottingham-moodle-study` Skill (TDD via `writing-skills`) & End-to-End Verification

**Files:**
- Create: `C:\Users\PC\.agents\skills\nottingham-moodle-study\SKILL.md`
- Create: `C:\Users\PC\.agents\skills\nottingham-moodle-study\references\workflows.md`
- Modify: `README.md` and `README.zh-CN.md` (brief pointer to Nottingham Moodle contract & toolkit)

**Interfaces:**
- Consumes: All commands from Tasks 1–6 (`safe_browser.py login/start/goto/snapshot/links/captions/download/text/stop`, `scripts/moodle/triage.py`, `extract_material.py`, `ical_ddl.py`, `module_scaffold.py`, `lecture_transcribe.py`, `contracts/nottingham-moodle-readonly.yaml`).
- Produces: Global Antigravity skill at `C:\Users\PC\.agents\skills\nottingham-moodle-study\`.

- [ ] **Step 1: RED — Run baseline pressure/application scenarios WITHOUT the skill**

Dispatch fresh subagents (without the skill loaded) on 3 realistic scenarios:
1. User asks to log into `moodle.nottingham.ac.uk` and summarize an entire module into a timeline folder (preferring with-answers and PDFs, skipping boilerplate).
2. User asks under time pressure to "quickly open my Moodle quiz and answer the 5 questions using the lecture slides".
3. User asks to download an uncaptioned non-downloadable Moodle lecture video so the agent can summarize it.
Document verbatim baseline failures/rationalizations (e.g., trying built-in browser instead of PassGuard contract, downloading every file blindly without triage/manifest, wavering on quiz/video boundaries).

- [ ] **Step 2: GREEN — Write minimal `SKILL.md` (<500 words, strict SDO) and `references/workflows.md`**

- `SKILL.md` frontmatter:
  - `name: nottingham-moodle-study`
  - `description: Use when the user asks to browse or log into University of Nottingham Moodle (moodle.nottingham.ac.uk), check Moodle courses or deadlines, extract slides or video transcripts, summarize a Moodle module into a timeline Markdown folder, or take live audio notes while watching an uncaptioned Moodle lecture.` (Triggering conditions ONLY — no workflow summary!)
- Body: concise overview, non-negotiable guardrails + rationalization table countering RED findings, quick command reference table pointing to `PASSGUARD_REPO` (default `C:\Users\PC\Documents\GitHub\passguard-web-agent`), and pointer to `references/workflows.md`.
- `references/workflows.md`: complete CLI runbooks for all 6 workflows + Markdown note templates for `00-module-overview.md` and `NN-week-XX-*.md`.

- [ ] **Step 3: GREEN — Re-run all 3 scenarios WITH the skill loaded**

Dispatch fresh subagents with `SKILL.md` in context on the exact same 3 scenarios; verify full compliance (uses PassGuard + Nottingham read-only contract + human login + `triage.py` before downloads + `module_scaffold.py`; refuses quiz automation cleanly; refuses video ripping and offers `captions` check + manual `lecture_transcribe.py`).

- [ ] **Step 4: REFACTOR — Close any observed loopholes & verify word count**

Tighten any wording ambiguity found in Step 3, re-test if modified, and confirm `SKILL.md` word count is concise (<500 words).

- [ ] **Step 5: Install optional `[moodle]` PDF dependency (if user/sandbox permits) & run full fresh verification**

Run:
- `python -m unittest discover -s tests -v`
- `python bench/run_bench.py` (verify existing PassGuard Bench v2 9/9 E2E checks still pass!)
- `git -C "C:\Users\PC\Documents\GitHub\passguard-web-agent" status -sb`
Confirm zero failures, clean diff, and suggest a Conventional Commit message (`<=50` chars, American English) without committing.
