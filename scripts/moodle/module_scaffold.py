"""Timeline module folder scaffold and incremental manifest updater for Moodle."""

from __future__ import annotations

import argparse
import copy
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

try:
    from .ical_ddl import format_deadlines_markdown, load_moodle_config
except ImportError:  # pragma: no cover - direct script execution fallback
    from ical_ddl import format_deadlines_markdown, load_moodle_config

DEFAULT_NOTES_ROOT = Path.home() / "Documents" / "MoodleNotes"

_WINDOWS_RESERVED_NAMES: frozenset[str] = frozenset(
    {
        "con",
        "prn",
        "aux",
        "nul",
        *(f"com{i}" for i in range(1, 10)),
        *(f"lpt{i}" for i in range(1, 10)),
    }
)

_PRESERVED_ITEM_FIELDS: tuple[str, ...] = ("local_path", "sha256", "summarized")

_STATS_ORDER: tuple[str, ...] = (
    "total",
    "selected",
    "skipped_no_answers_superseded",
    "skipped_format_duplicate",
    "skipped_content_duplicate",
    "skipped_low_value",
    "skipped_video_no_download",
    "skipped_quiz_assessment",
    "expand_folder",
)

_OVERVIEW_FILENAME = "00-module-overview.md"
_MANIFEST_FILENAME = "materials-manifest.json"


def slugify_segment(name: str, max_len: int = 48) -> str:
    """Convert a module or section title into a Windows-safe path segment."""
    cleaned = (name or "").strip().lower()
    cleaned = re.sub(r'[<>:"/\\|?*\x00-\x1f]+', " ", cleaned)
    cleaned = re.sub(r"[^a-z0-9\u3400-\u4dbf\u4e00-\u9fff-]+", "-", cleaned)
    cleaned = re.sub(r"-{2,}", "-", cleaned).strip(".- ")

    if max_len > 0 and len(cleaned) > max_len:
        cleaned = cleaned[:max_len].strip(".- ")

    if not cleaned:
        cleaned = "section"

    if cleaned in _WINDOWS_RESERVED_NAMES:
        cleaned = f"mod-{cleaned}"
        if max_len > 0 and len(cleaned) > max_len:
            cleaned = cleaned[:max_len].strip(".- ")
            if not cleaned or cleaned in _WINDOWS_RESERVED_NAMES:
                cleaned = "section"

    return cleaned


def _resolve_notes_root(out_root: Path | None) -> Path:
    if out_root is not None:
        return Path(out_root).expanduser()
    cfg = load_moodle_config()
    cfg_root = str(cfg.get("notes_root") or "").strip()
    if cfg_root:
        return Path(cfg_root).expanduser()
    return DEFAULT_NOTES_ROOT


def _escape_md(text: str) -> str:
    return " ".join(str(text).replace("|", "\\|").splitlines()).strip()


def _has_preserved_data(item: dict[str, Any]) -> bool:
    return any(item.get(field) is not None for field in _PRESERVED_ITEM_FIELDS)


def _safe_note_filename(raw_name: Any) -> str:
    candidate = Path(str(raw_name or "").strip()).name
    if not candidate or candidate in {".", "..", _OVERVIEW_FILENAME, _MANIFEST_FILENAME}:
        return ""
    if not candidate.lower().endswith(".md"):
        return ""
    return candidate


def _section_href_set(section: dict[str, Any]) -> set[str]:
    return {
        str(item.get("href") or "").strip()
        for item in (section.get("items") or [])
        if str(item.get("href") or "").strip()
    }


def _assign_prior_section_note_files(
    sections: list[dict[str, Any]],
    prior_sections: list[dict[str, Any]],
    used_note_files: set[str],
) -> None:
    claimed_prior: set[int] = set()
    matched_incoming: set[int] = set()

    def _bind(inc_idx: int, prior_idx: int) -> None:
        matched_incoming.add(inc_idx)
        claimed_prior.add(prior_idx)
        candidate_prior = _safe_note_filename(prior_sections[prior_idx].get("note_file"))
        if candidate_prior and candidate_prior not in used_note_files:
            used_note_files.add(candidate_prior)
            sections[inc_idx]["note_file"] = candidate_prior

    # Round 1: match by exact normalized slug.
    for inc_idx, sec in enumerate(sections):
        inc_slug = str(sec.get("slug") or "").strip().lower()
        if not inc_slug:
            continue
        for p_idx, p_sec in enumerate(prior_sections):
            if p_idx not in claimed_prior and str(p_sec.get("slug") or "").strip().lower() == inc_slug:
                _bind(inc_idx, p_idx)
                break

    # Round 2: match by highest shared item href overlap.
    overlap_candidates: list[tuple[int, int, int]] = []
    for inc_idx, sec in enumerate(sections):
        if inc_idx in matched_incoming:
            continue
        inc_hrefs = _section_href_set(sec)
        if not inc_hrefs:
            continue
        for p_idx, p_sec in enumerate(prior_sections):
            if p_idx in claimed_prior:
                continue
            overlap = len(inc_hrefs & _section_href_set(p_sec))
            if overlap > 0:
                overlap_candidates.append((overlap, inc_idx, p_idx))
    overlap_candidates.sort(key=lambda entry: (-entry[0], entry[1], entry[2]))
    for _, inc_idx, p_idx in overlap_candidates:
        if inc_idx in matched_incoming or p_idx in claimed_prior:
            continue
        _bind(inc_idx, p_idx)

    # Round 3: match remaining sections (e.g., empty sections) by normalized title.
    for inc_idx, sec in enumerate(sections):
        if inc_idx in matched_incoming:
            continue
        inc_title = str(sec.get("title") or "").strip().lower()
        if not inc_title:
            continue
        for p_idx, p_sec in enumerate(prior_sections):
            if p_idx not in claimed_prior and str(p_sec.get("title") or "").strip().lower() == inc_title:
                _bind(inc_idx, p_idx)
                break


def _compute_stats(sections: list[dict[str, Any]]) -> dict[str, int]:
    stats: dict[str, int] = {key: 0 for key in _STATS_ORDER}
    for sec in sections:
        for item in sec.get("items") or []:
            stats["total"] += 1
            status = str(item.get("status") or "")
            if status in stats:
                stats[status] += 1
    return stats


def _merge_prior_manifest(
    incoming: dict[str, Any],
    manifest_path: Path,
) -> dict[str, Any]:
    merged = copy.deepcopy(incoming)
    sections = merged.setdefault("sections", [])

    prior_sections: list[dict[str, Any]] = []
    if manifest_path.is_file():
        raw_prior = manifest_path.read_text(encoding="utf-8").strip()
        if raw_prior:
            loaded_prior = json.loads(raw_prior)
            if isinstance(loaded_prior, dict):
                raw_secs = loaded_prior.get("sections")
                if isinstance(raw_secs, list):
                    prior_sections = [s for s in raw_secs if isinstance(s, dict)]

    prior_by_href: dict[str, dict[str, Any]] = {}
    prior_by_id: dict[str, dict[str, Any]] = {}
    for p_sec in prior_sections:
        for p_item in p_sec.get("items") or []:
            if not isinstance(p_item, dict):
                continue
            p_href = str(p_item.get("href") or "").strip()
            p_id = str(p_item.get("id") or "").strip()
            if p_href:
                existing = prior_by_href.get(p_href)
                if existing is None or (
                    not _has_preserved_data(existing) and _has_preserved_data(p_item)
                ):
                    prior_by_href[p_href] = p_item
            if p_id and p_id not in prior_by_id:
                prior_by_id[p_id] = p_item

    used_note_files: set[str] = {_OVERVIEW_FILENAME, _MANIFEST_FILENAME}

    for sec in sections:
        sec.pop("note_file", None)
        for item in sec.get("items") or []:
            href = str(item.get("href") or "").strip()
            item_id = str(item.get("id") or "").strip()
            prior_item = prior_by_href.get(href) if href else prior_by_id.get(item_id)
            if prior_item is not None:
                for field in _PRESERVED_ITEM_FIELDS:
                    if item.get(field) is None and prior_item.get(field) is not None:
                        item[field] = prior_item[field]

    # Pass 1: preserve prior section note_file mappings before assigning new filenames.
    _assign_prior_section_note_files(sections, prior_sections, used_note_files)

    # Pass 2: assign deterministic timeline filenames for newly added sections.
    for pos, sec in enumerate(sections, start=1):
        if sec.get("note_file"):
            continue
        sec_num = int(sec.get("index", pos))
        seg = slugify_segment(
            str(sec.get("slug") or sec.get("title") or f"section-{sec_num}")
        )
        base_name = f"{sec_num:02d}-{seg}"
        note_filename = f"{base_name}.md"
        suffix = 2
        while note_filename in used_note_files:
            note_filename = f"{base_name}-{suffix}.md"
            suffix += 1
        used_note_files.add(note_filename)
        sec["note_file"] = note_filename

    if not isinstance(merged.get("stats"), dict):
        merged["stats"] = _compute_stats(sections)
    else:
        computed = _compute_stats(sections)
        for key in _STATS_ORDER:
            merged["stats"].setdefault(key, computed[key])

    return merged


def _render_section_markdown(
    section: dict[str, Any],
    sec_pos: int,
    module_title: str,
    module_url: str,
) -> str:
    sec_num = int(section.get("index", sec_pos))
    sec_title = str(section.get("title") or f"Section {sec_num}")
    sec_summary = str(section.get("summary") or "").strip()
    items = section.get("items") or []

    selected_items = [it for it in items if it.get("status") == "selected"]
    deferred_items = [it for it in items if it.get("status") != "selected"]
    with_answers_items = [
        it for it in selected_items if it.get("answer_tier") == "with_answers"
    ]

    lines: list[str] = [
        f"# {sec_title}",
        "",
        f"- **Module:** {module_title}",
        f"- **Section Index:** {sec_num:02d}",
    ]
    if module_url:
        lines.append(f"- **Source URL:** {module_url}")
    if sec_summary:
        lines.append(f"- **Section Summary:** {sec_summary}")

    lines.extend(["", "## Adopted Materials (已采用资料)", ""])
    if selected_items:
        lines.extend(
            [
                "| Title | Answer Tier | Format | Local Path / Link |",
                "| --- | --- | --- | --- |",
            ]
        )
        for item in selected_items:
            title_cell = _escape_md(str(item.get("title") or "(untitled)"))
            tier = str(item.get("answer_tier") or "neutral")
            tier_cell = "`with_answers`" if tier == "with_answers" else _escape_md(tier)
            fmt_cell = _escape_md(str(item.get("format_kind") or "unknown"))
            local_path = str(item.get("local_path") or "").strip()
            href = str(item.get("href") or "").strip()
            loc_cell = _escape_md(local_path or href or "pending download")
            lines.append(f"| {title_cell} | {tier_cell} | {fmt_cell} | {loc_cell} |")
    else:
        lines.append("No selected materials in this section.")

    lines.extend(["", "## Skipped / Deferred Materials (已跳过与备查)", ""])
    if deferred_items:
        for item in deferred_items:
            title = str(item.get("title") or "(untitled)")
            status = str(item.get("status") or "skipped")
            reason = str(item.get("reason") or "").strip()
            superseded_by = item.get("superseded_by")
            entry = f"- **{title}** — `{status}`"
            if reason:
                entry += f": {reason}"
            if superseded_by:
                entry += f" (superseded_by: `{superseded_by}`)"
            if status == "skipped_video_no_download" and "lecture_transcribe.py" not in entry:
                entry += " — Check video captions/transcript or run `scripts/moodle/lecture_transcribe.py`."
            elif status == "skipped_quiz_assessment" and "never automated" not in entry.lower():
                entry += " — Deadline-only tracking; never automated."
            lines.append(entry)
    else:
        lines.append("No skipped or deferred materials in this section.")

    lines.extend(
        [
            "",
            "## Core Knowledge Points (核心知识点)",
            "",
            "- _Pending synthesis from adopted section materials._",
            "",
            "## Worked Examples & Case Solutions (案例与习题要点)",
            "",
        ]
    )
    if with_answers_items:
        for item in with_answers_items:
            lines.append(
                f"- Priority `with_answers` reference: **{item.get('title', '(untitled)')}**"
            )
    else:
        lines.append("- _No `with_answers` materials flagged; summarize worked examples here._")

    lines.extend(
        [
            "",
            "## Visual Checkpoints & Review Questions (回看提醒与自测题)",
            "",
            "- _Add slide/recording timestamps to revisit and self-test questions here._",
            "",
        ]
    )
    return "\n".join(lines)


def _render_overview_markdown(
    manifest: dict[str, Any],
    module_title: str,
    deadlines: list[dict[str, Any]] | None,
) -> str:
    module_url = str(manifest.get("module_url") or "").strip()
    stats = manifest.get("stats") or {}
    sections = manifest.get("sections") or []
    updated_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    lines: list[str] = [
        f"# {module_title}",
        "",
        f"- **Source URL:** {module_url or '(not provided)'}",
        f"- **Last Updated (UTC):** {updated_utc}",
        "",
        "## Triage Summary (课件筛选统计)",
        "",
        "| Metric | Count |",
        "| --- | ---: |",
    ]
    for key in _STATS_ORDER:
        lines.append(f"| `{key}` | {int(stats.get(key, 0))} |")

    lines.extend(["", "## Timeline Index (课程时间线目录)", ""])
    if sections:
        for pos, sec in enumerate(sections, start=1):
            sec_num = int(sec.get("index", pos))
            sec_title = _escape_md(str(sec.get("title") or f"Section {sec_num}"))
            note_file = str(sec.get("note_file") or "")
            items = sec.get("items") or []
            selected_count = sum(1 for it in items if it.get("status") == "selected")
            skipped_count = len(items) - selected_count
            lines.append(
                f"- [{sec_num:02d}. {sec_title}](./{note_file}) "
                f"({selected_count} selected, {skipped_count} skipped/deferred)"
            )
    else:
        lines.append("No sections found in manifest.")

    lines.extend(["", "## Upcoming Deadlines (近期 DDL)", ""])
    if deadlines:
        lines.append(format_deadlines_markdown(deadlines))
    else:
        lines.append(
            "No upcoming deadlines provided. Run `python scripts/moodle/ical_ddl.py upcoming` "
            "to fetch and populate upcoming deadlines."
        )

    lines.extend(
        [
            "",
            "## Full Materials Audit",
            "",
            "- See [materials-manifest.json](./materials-manifest.json) for item-level triage "
            "decisions, local file paths, and SHA-256 checksums.",
            "",
        ]
    )
    return "\n".join(lines)


def scaffold_module_folder(
    manifest: dict[str, Any],
    out_root: Path | None = None,
    module_name: str = "",
    deadlines: list[dict[str, Any]] | None = None,
    force: bool = False,
) -> dict[str, Any]:
    """Create or incrementally update a timeline-ordered Moodle module study folder."""
    root = _resolve_notes_root(out_root)
    module_title = (
        (module_name or "").strip()
        or str(manifest.get("module_title") or "").strip()
        or "moodle-module"
    )
    module_dir = root / slugify_segment(module_title, max_len=64)
    raw_dir = module_dir / "raw"
    module_dir.mkdir(parents=True, exist_ok=True)
    raw_dir.mkdir(parents=True, exist_ok=True)

    manifest_path = module_dir / _MANIFEST_FILENAME
    overview_path = module_dir / _OVERVIEW_FILENAME

    merged_manifest = _merge_prior_manifest(manifest, manifest_path)
    if module_name.strip() or not merged_manifest.get("module_title"):
        merged_manifest["module_title"] = module_title

    module_url = str(merged_manifest.get("module_url") or "").strip()
    created_files: list[str] = []
    preserved_files: list[str] = []

    for pos, section in enumerate(merged_manifest.get("sections") or [], start=1):
        note_path = module_dir / str(section["note_file"])
        if note_path.exists() and not force:
            preserved_files.append(str(note_path))
        else:
            rendered_section = _render_section_markdown(
                section,
                sec_pos=pos,
                module_title=module_title,
                module_url=module_url,
            )
            note_path.write_text(rendered_section, encoding="utf-8")
            created_files.append(str(note_path))

    overview_text = _render_overview_markdown(
        merged_manifest,
        module_title=module_title,
        deadlines=deadlines,
    )
    overview_path.write_text(overview_text, encoding="utf-8")

    manifest_path.write_text(
        json.dumps(merged_manifest, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )

    return {
        "ok": True,
        "module_dir": str(module_dir),
        "overview_path": str(overview_path),
        "manifest_path": str(manifest_path),
        "raw_dir": str(raw_dir),
        "created_files": created_files,
        "preserved_files": preserved_files,
    }


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for scaffolding or incrementally updating a Moodle study folder."""
    parser = argparse.ArgumentParser(
        description="Scaffold a timeline-ordered Moodle module study folder from materials-manifest.json."
    )
    parser.add_argument("--manifest", required=True, help="Path to materials-manifest.json.")
    parser.add_argument("--module", default="", help="Optional module title override.")
    parser.add_argument("--out-root", default=None, help="Optional notes root directory override.")
    parser.add_argument("--deadlines", default=None, help="Optional deadlines JSON file path.")
    parser.add_argument("--force", action="store_true", help="Overwrite existing section Markdown files.")
    args = parser.parse_args(argv)

    manifest_payload = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
    if not isinstance(manifest_payload, dict):
        raise ValueError("Manifest JSON must be an object.")

    deadlines_list: list[dict[str, Any]] | None = None
    if args.deadlines:
        raw_deadlines = json.loads(Path(args.deadlines).read_text(encoding="utf-8"))
        if not isinstance(raw_deadlines, list):
            raise ValueError("Deadlines JSON must be a list of deadline objects.")
        deadlines_list = raw_deadlines

    out_root = Path(args.out_root) if args.out_root else None
    result = scaffold_module_folder(
        manifest_payload,
        out_root=out_root,
        module_name=args.module,
        deadlines=deadlines_list,
        force=args.force,
    )

    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
