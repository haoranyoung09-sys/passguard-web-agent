"""Local study material extractor with PassGuard secret redaction and prompt-injection checks.

Supports `.pdf` (optional `pypdf`), `.pptx` (`python-pptx`), `.docx` (pure-stdlib XML),
`.vtt` / `.srt` (timestamp normalization and rolling caption deduplication), and `.txt` / `.md`.
"""

from __future__ import annotations

import argparse
import html
import json
import re
import sys
import zipfile
from collections import deque
from pathlib import Path
from typing import Any
from xml.etree import ElementTree as ET

SCRIPTS_DIR = Path(__file__).resolve().parent.parent
REPO_ROOT = SCRIPTS_DIR.parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from security import SecurityPolicy, detect_prompt_injection, redact_text  # noqa: E402

SUPPORTED_EXTENSIONS: frozenset[str] = frozenset(
    {".pdf", ".pptx", ".docx", ".vtt", ".srt", ".txt", ".md"}
)

_TS_LINE_RE = re.compile(
    r"^\s*(?:(\d{1,3}):)?(\d{2}):(\d{2})[.,](\d{3})\s*-->\s*"
    r"(?:(\d{1,3}):)?(\d{2}):(\d{2})[.,](\d{3})(?:\s+.*)?$"
)
_TAG_RE = re.compile(r"<[^>]+>")
_CUE_INDEX_RE = re.compile(r"^\s*\d+\s*$")
_SKIP_BLOCK_PREFIX_RE = re.compile(r"^(?:NOTE|STYLE|REGION)(?:\b|\s|$)")


def _load_security_policy() -> SecurityPolicy:
    rules_path = REPO_ROOT / "rules.yaml"
    if rules_path.exists():
        return SecurityPolicy.from_yaml(rules_path)
    return SecurityPolicy()


def _error_result(path: Path, kind: str, error: str) -> dict[str, Any]:
    return {
        "ok": False,
        "path": str(path),
        "kind": kind,
        "error": error,
        "text": "",
        "warnings": [],
        "char_count": 0,
        "page_or_slide_count": 0,
    }


def _xml_local_name(tag: str) -> str:
    if "}" in tag:
        return tag.rsplit("}", 1)[1]
    return tag


def _extract_docx_paragraph(p_elem: ET.Element) -> str:
    parts: list[str] = []
    for node in p_elem.iter():
        name = _xml_local_name(node.tag)
        if name == "t":
            parts.append(node.text or "")
        elif name == "tab":
            parts.append("\t")
        elif name in {"br", "cr"}:
            parts.append("\n")
        elif name == "p" and node is not p_elem:
            if parts and not parts[-1].endswith("\n"):
                parts.append("\n")
    return "".join(parts).strip()


def _extract_docx_blocks(container: ET.Element, lines: list[str]) -> None:
    for child in container:
        name = _xml_local_name(child.tag)
        if name == "p":
            text = _extract_docx_paragraph(child)
            if text:
                lines.append(text)
        elif name == "tbl":
            for row in child:
                if _xml_local_name(row.tag) != "tr":
                    continue
                row_cells: list[str] = []
                for cell in row:
                    if _xml_local_name(cell.tag) != "tc":
                        continue
                    cell_lines: list[str] = []
                    _extract_docx_blocks(cell, cell_lines)
                    cell_text = " ".join(part.strip() for part in cell_lines if part.strip())
                    row_cells.append(cell_text)
                if any(row_cells):
                    lines.append(" | ".join(row_cells))
        elif name == "sdt":
            for sub in child:
                if _xml_local_name(sub.tag) == "sdtContent":
                    _extract_docx_blocks(sub, lines)
        else:
            _extract_docx_blocks(child, lines)


def extract_docx_stdlib(path: Path) -> str:
    """Extract paragraph and table text from a `.docx` archive using pure stdlib."""
    with zipfile.ZipFile(path, "r") as zf:
        if "word/document.xml" not in zf.namelist():
            raise ValueError(f"Missing 'word/document.xml' in DOCX archive: {path}")
        xml_bytes = zf.read("word/document.xml")

    root = ET.fromstring(xml_bytes)
    body = None
    for elem in root.iter():
        if _xml_local_name(elem.tag) == "body":
            body = elem
            break
    target = body if body is not None else root
    lines: list[str] = []
    _extract_docx_blocks(target, lines)
    return "\n".join(lines)


def _format_caption_timestamp(hours_str: str | None, mins_str: str, secs_str: str) -> str:
    hours = int(hours_str) if hours_str is not None else 0
    mins = int(mins_str)
    secs = int(secs_str)
    if hours > 0:
        return f"[{hours:02d}:{mins:02d}:{secs:02d}]"
    return f"[{mins:02d}:{secs:02d}]"


def _clean_caption_line(line: str) -> str:
    without_tags = _TAG_RE.sub("", line)
    unescaped = html.unescape(without_tags)
    return re.sub(r"\s+", " ", unescaped).strip()


def parse_vtt_or_srt(raw: str) -> str:
    """Clean WebVTT or SRT captions, normalize timestamps, and collapse rolling duplicates."""
    normalized = raw.lstrip("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
    raw_lines = normalized.split("\n")

    # Group into cues: (timestamp_prefix, raw_caption_lines)
    cues: list[tuple[str, list[str]]] = []
    idx = 0
    total = len(raw_lines)

    # Skip WEBVTT file header and optional metadata lines up to the first blank line.
    if total > 0 and raw_lines[0].strip().upper().startswith("WEBVTT"):
        idx = 1
        while idx < total and raw_lines[idx].strip():
            idx += 1

    current_ts = ""
    current_lines: list[str] = []

    def _flush_cue() -> None:
        nonlocal current_ts, current_lines
        if current_lines:
            cues.append((current_ts, current_lines))
        current_ts = ""
        current_lines = []

    while idx < total:
        stripped = raw_lines[idx].strip()

        if not stripped:
            _flush_cue()
            idx += 1
            continue

        if not current_ts and not current_lines and _SKIP_BLOCK_PREFIX_RE.match(stripped):
            while idx < total and raw_lines[idx].strip():
                idx += 1
            continue

        ts_match = _TS_LINE_RE.match(stripped)
        if ts_match:
            _flush_cue()
            current_ts = _format_caption_timestamp(
                ts_match.group(1), ts_match.group(2), ts_match.group(3)
            )
            idx += 1
            continue

        # Skip numeric cue index appearing immediately before a timestamp line.
        if (
            not current_lines
            and _CUE_INDEX_RE.match(stripped)
            and idx + 1 < total
            and _TS_LINE_RE.match(raw_lines[idx + 1].strip())
        ):
            idx += 1
            continue

        current_lines.append(stripped)
        idx += 1

    _flush_cue()

    output_lines: list[str] = []
    prev_cue_norms: deque[str] = deque(maxlen=4)
    last_full_words: list[str] = []
    last_emitted_words: list[str] = []

    for ts, cue_lines in cues:
        kept_parts: list[str] = []
        cue_norms: list[str] = []

        for raw_line in cue_lines:
            cleaned = _clean_caption_line(raw_line)
            if not cleaned:
                continue

            words = cleaned.split()
            norm_words = [w.lower() for w in words]
            norm_text = " ".join(norm_words)

            if norm_text in prev_cue_norms or norm_text in cue_norms:
                last_full_words = norm_words
                continue

            emitted = cleaned
            if (
                last_full_words
                and len(norm_words) > len(last_full_words)
                and norm_words[: len(last_full_words)] == last_full_words
            ):
                emitted = " ".join(words[len(last_full_words) :]).strip()
            elif (
                last_emitted_words
                and len(norm_words) > len(last_emitted_words)
                and norm_words[: len(last_emitted_words)] == last_emitted_words
            ):
                emitted = " ".join(words[len(last_emitted_words) :]).strip()

            last_full_words = norm_words
            cue_norms.append(norm_text)

            if not emitted:
                continue
            emitted_words = [w.lower() for w in emitted.split()]
            emitted_norm = " ".join(emitted_words)
            if emitted_norm in prev_cue_norms:
                continue

            last_emitted_words = emitted_words
            kept_parts.append(emitted)

        prev_cue_norms.clear()
        prev_cue_norms.extend(cue_norms)

        if kept_parts:
            joined = " ".join(kept_parts)
            output_lines.append(f"{ts} {joined}".strip() if ts else joined)

    return "\n".join(output_lines)


def _read_utf8_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        return path.read_text(encoding="utf-8", errors="replace")


def _extract_pdf(path: Path) -> tuple[str, int, list[str]]:
    from pypdf import PdfReader

    reader = PdfReader(str(path))
    pages = list(reader.pages)
    page_count = len(pages)
    chunks: list[str] = []
    low_text_pages = 0

    for idx, page in enumerate(pages, start=1):
        raw_text = (page.extract_text() or "").strip()
        non_ws_len = len(re.sub(r"\s+", "", raw_text))
        if non_ws_len < 20:
            low_text_pages += 1
        if raw_text:
            chunks.append(f"[Page {idx}] {raw_text}")

    warnings: list[str] = []
    if page_count > 0 and low_text_pages / page_count > 0.5:
        warnings.append(
            f"PDF may be scanned or image-only ({low_text_pages}/{page_count} pages have "
            "<20 non-whitespace characters)."
        )
    return "\n\n".join(chunks), page_count, warnings


def _extract_pptx_shape_lines(
    shape: Any, title_shape_id: int | None, lines: list[str]
) -> None:
    if title_shape_id is not None and getattr(shape, "shape_id", None) == title_shape_id:
        return

    if getattr(shape, "has_text_frame", False):
        for para in shape.text_frame.paragraphs:
            text = " ".join(para.text.split())
            if text:
                lines.append(text)

    if getattr(shape, "has_table", False):
        for row in shape.table.rows:
            cells = [" ".join(cell.text.split()) for cell in row.cells]
            if any(cells):
                lines.append(" | ".join(cells))

    if hasattr(shape, "shapes"):
        for sub_shape in shape.shapes:
            _extract_pptx_shape_lines(sub_shape, title_shape_id, lines)


def _extract_pptx(path: Path) -> tuple[str, int]:
    from pptx import Presentation

    prs = Presentation(str(path))
    slides = list(prs.slides)
    blocks: list[str] = []

    for idx, slide in enumerate(slides, start=1):
        slide_lines: list[str] = [f"[Slide {idx}]"]
        title_shape = getattr(slide.shapes, "title", None)
        title_shape_id = getattr(title_shape, "shape_id", None) if title_shape is not None else None
        if title_shape is not None and getattr(title_shape, "has_text_frame", False):
            title_text = " ".join(title_shape.text_frame.text.split())
            if title_text:
                slide_lines.append(title_text)

        for shape in slide.shapes:
            _extract_pptx_shape_lines(shape, title_shape_id, slide_lines)

        if getattr(slide, "has_notes_slide", False):
            notes_frame = getattr(slide.notes_slide, "notes_text_frame", None)
            if notes_frame is not None:
                notes_text = " ".join(notes_frame.text.split())
                if notes_text:
                    slide_lines.append(f"Notes: {notes_text}")

        blocks.append("\n".join(slide_lines))

    return "\n\n".join(blocks), len(slides)


def extract_file(path: Path, max_chars: int = 60000) -> dict[str, Any]:
    """Extract text from a supported local study file with redaction and injection checks."""
    target = Path(path)
    ext = target.suffix.lower()
    kind = ext.lstrip(".") or "unknown"

    if not target.exists() or not target.is_file():
        return _error_result(target, kind, f"File not found: {target}")

    if ext not in SUPPORTED_EXTENSIONS:
        return _error_result(
            target,
            kind,
            f"Unsupported file extension '{ext or '(none)'}'. Supported: "
            f"{', '.join(sorted(SUPPORTED_EXTENSIONS))}",
        )

    warnings: list[str] = []
    page_or_slide_count = 0

    try:
        if ext == ".pdf":
            try:
                text, page_or_slide_count, pdf_warnings = _extract_pdf(target)
                warnings.extend(pdf_warnings)
            except ImportError:
                return _error_result(
                    target,
                    "pdf",
                    "Missing optional dependency 'pypdf'. Install with: pip install pypdf",
                )
        elif ext == ".pptx":
            try:
                text, page_or_slide_count = _extract_pptx(target)
            except ImportError:
                return _error_result(
                    target,
                    "pptx",
                    "Missing optional dependency 'python-pptx'. Install with: pip install python-pptx",
                )
        elif ext == ".docx":
            text = extract_docx_stdlib(target)
        elif ext in {".vtt", ".srt"}:
            text = parse_vtt_or_srt(target.read_text(encoding="utf-8", errors="replace"))
        else:
            text = _read_utf8_text(target)
    except Exception as exc:  # noqa: BLE001 - return structured failure for corrupt files
        return _error_result(target, kind, f"Failed to extract {kind.upper()} file: {exc}")

    policy = _load_security_policy()
    text = redact_text(text, policy)

    injection_hits = detect_prompt_injection(text, policy)
    if injection_hits:
        warnings.append(
            "Potential prompt injection detected: " + "; ".join(injection_hits)
        )

    limit = max(0, int(max_chars))
    if len(text) > limit:
        orig_len = len(text)
        text = text[:limit]
        warnings.append(
            f"Extracted text truncated to {limit} characters (original length: {orig_len})."
        )

    return {
        "ok": True,
        "path": str(target),
        "kind": kind,
        "text": text,
        "warnings": warnings,
        "char_count": len(text),
        "page_or_slide_count": page_or_slide_count,
    }


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for extracting a local study file or directory of materials."""
    parser = argparse.ArgumentParser(
        description="Extract local Moodle study materials with PassGuard redaction."
    )
    parser.add_argument("target", help="Path to a supported file or directory.")
    parser.add_argument("--json", action="store_true", help="Output structured JSON.")
    parser.add_argument(
        "--max-chars",
        type=int,
        default=60000,
        help="Maximum character count per extracted file (default: 60000).",
    )
    args = parser.parse_args(argv)

    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(encoding="utf-8")

    target = Path(args.target)
    if target.is_dir():
        files = sorted(
            (
                p
                for p in target.rglob("*")
                if p.is_file() and p.suffix.lower() in SUPPORTED_EXTENSIONS
            ),
            key=lambda p: str(p),
        )
        results = [extract_file(p, max_chars=args.max_chars) for p in files]
        if args.json:
            print(json.dumps(results, ensure_ascii=False, indent=2))
        else:
            for item in results:
                print(f"=== {item['path']} ===")
                if item["ok"]:
                    for warning in item["warnings"]:
                        print(f"[WARNING] {warning}")
                    print(item["text"])
                else:
                    print(f"[ERROR] {item['error']}")
                print()
        return 0 if all(item["ok"] for item in results) else 1

    result = extract_file(target, max_chars=args.max_chars)
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        if result["ok"]:
            for warning in result["warnings"]:
                print(f"[WARNING] {warning}", file=sys.stderr)
            print(result["text"])
        else:
            print(f"[ERROR] {result['error']}", file=sys.stderr)
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
