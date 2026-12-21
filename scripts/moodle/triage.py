"""Smart courseware triage, deduplication, and manifest engine for Moodle modules.

Runs before downloading Moodle files to prioritize higher-value materials
(with-answers > neutral > no-answers, PDF > PPTX > DOCX > text > web_page,
full slides > multi-up handouts), filter administrative clutter, deduplicate
renamed copies via 5-gram Jaccard similarity, and emit ``materials-manifest.json``.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse

ANSWER_SCORE: dict[str, int] = {
    "with_answers": 100,
    "neutral": 0,
    "no_answers": -50,
}

FORMAT_SCORE: dict[str, int] = {
    "pdf": 40,
    "pptx": 25,
    "docx": 20,
    "text": 15,
    "web_page": 10,
    "unknown": 5,
}

VALID_ACTIVITY_TYPES: frozenset[str] = frozenset(
    {
        "resource",
        "folder",
        "page",
        "book",
        "url",
        "assign",
        "quiz",
        "lti",
        "forum",
        "unknown",
    }
)

STATS_STATUS_KEYS: tuple[str, ...] = (
    "selected",
    "skipped_low_value",
    "skipped_no_answers_superseded",
    "skipped_format_duplicate",
    "skipped_content_duplicate",
    "skipped_quiz_assessment",
    "skipped_video_no_download",
    "expand_folder",
)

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

_EXTENSION_TO_FORMAT: tuple[tuple[str, str], ...] = (
    (".tar.gz", "archive"),
    (".pdf", "pdf"),
    (".pptx", "pptx"),
    (".ppt", "pptx"),
    (".docx", "docx"),
    (".doc", "docx"),
    (".txt", "text"),
    (".md", "text"),
    (".vtt", "text"),
    (".srt", "text"),
    (".zip", "archive"),
    (".rar", "archive"),
    (".7z", "archive"),
    (".exe", "archive"),
    (".dmg", "archive"),
    (".mp4", "media"),
    (".mov", "media"),
    (".webm", "media"),
    (".m3u8", "media"),
    (".mpd", "media"),
    (".mkv", "media"),
    (".avi", "media"),
    (".mp3", "media"),
    (".m4a", "media"),
)

_MEDIA_URL_RE = re.compile(
    r"(?:echo360|panopto|microsoftstream|stream\.microsoft|/streams?/)",
    re.IGNORECASE,
)

# Negative answer markers MUST be evaluated before positive markers so phrases
# such as "no answers" never match "answers".
_NEGATIVE_ANSWER_EN_RE = re.compile(
    r"\b(?:"
    r"no\s+answers?|without\s+answers?|no\s+solutions?|without\s+solutions?|"
    r"unannotated|blank|questions?\s+only|exercises?\s+only|student\s+version|unsolved"
    r")\b",
    re.IGNORECASE,
)
_NEGATIVE_ANSWER_ZH_RE = re.compile(r"(?:不含答案|无答案|空白版|题目版)")

_POSITIVE_ANSWER_EN_RE = re.compile(
    r"\b(?:"
    r"with\s+answers?|with\s+solutions?|model\s+answer\s+key|answer\s+key|model\s+answers?|"
    r"solutions?|answers?|worked|annotated|filled|completed|marked"
    r")\b",
    re.IGNORECASE,
)
_POSITIVE_ANSWER_ZH_RE = re.compile(r"(?:带答案|含答案|有答案|解析版|答案版)")

_LAYOUT_MARKER_RE = re.compile(
    r"\b(?:"
    r"\d+\s*slides?\s*per\s*page|\d+\s*per\s*page|\d+\s*up|"
    r"accessible\s+version|notes\s+view|handout|printable|accessible"
    r")\b",
    re.IGNORECASE,
)

_PROTECTED_STUDY_EN_RE = re.compile(
    r"\b(?:"
    r"syllabus|module\s+outline|course\s+overview|reading\s+list|"
    r"lectures?|workshops?|seminars?|tutorials?|labs?|"
    r"case\s+stud(?:y|ies)|past\s+papers?|revision"
    r")\b",
    re.IGNORECASE,
)
_PROTECTED_STUDY_ZH_RE = re.compile(
    r"(?:教学大纲|课程大纲|大纲|阅读清单|讲义|研讨会|实验|案例分析|历年真题|复习)"
)

_LOW_VALUE_RULES: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\bhousekeeping\b", re.IGNORECASE), "Administrative boilerplate: housekeeping notice"),
    (re.compile(r"\broom\s+change\b", re.IGNORECASE), "Administrative boilerplate: room change notice"),
    (
        re.compile(
            r"\bwelcome\s+(?:notice|message|note|guide)\b|\bwelcome\s*&\b|^welcome(?:\s+to\s+the\s+(?:module|course))?$",
            re.IGNORECASE,
        ),
        "Administrative boilerplate: welcome notice",
    ),
    (re.compile(r"\b(?:timetable|schedule)\b", re.IGNORECASE), "Administrative boilerplate: timetable/schedule"),
    (
        re.compile(
            r"\battendance\b|\b(?<!shift\s)(?<!cpu\s)(?<!processor\s)(?<!memory\s)(?<!hardware\s)(?<!status\s)(?<!instruction\s)register\b",
            re.IGNORECASE,
        ),
        "Administrative boilerplate: attendance/register",
    ),
    (
        re.compile(r"\b(?:evaluation|feedback\s+survey|module\s+feedback|course\s+feedback)\b", re.IGNORECASE),
        "Administrative boilerplate: evaluation/feedback survey",
    ),
    (
        re.compile(r"\b(?:student\s+staff(?:\s+forum)?|meeting\s+minutes|minutes)\b", re.IGNORECASE),
        "Administrative boilerplate: student-staff forum or meeting minutes",
    ),
    (
        re.compile(r"\b(?:mitigating|extenuating)\s+circumstances\b", re.IGNORECASE),
        "Administrative boilerplate: mitigating/extenuating circumstances",
    ),
    (
        re.compile(r"\b(?:academic\s+misconduct|plagiarism(?:\s+policy)?)\b", re.IGNORECASE),
        "Administrative boilerplate: academic misconduct/plagiarism policy",
    ),
    (
        re.compile(r"\b(?:harvard\s+)?referencing(?:\s+guide)?\b", re.IGNORECASE),
        "Administrative boilerplate: referencing guide",
    ),
    (re.compile(r"\bcover\s+sheet\b", re.IGNORECASE), "Administrative boilerplate: cover sheet"),
    (re.compile(r"\baccessibility\s+statement\b", re.IGNORECASE), "Administrative boilerplate: accessibility statement"),
    (re.compile(r"\bcampus\s+map\b", re.IGNORECASE), "Administrative boilerplate: campus map"),
    (
        re.compile(r"\bsoftware\s+installation(?:\s+guide)?\b", re.IGNORECASE),
        "Administrative boilerplate: software installation guide",
    ),
    (
        re.compile(r"\b(?:blank\s+template|empty\s+placeholder)\b", re.IGNORECASE),
        "Administrative boilerplate: blank template/placeholder",
    ),
)

_STRIP_EXT_RE = re.compile(
    r"(?:\.tar\.gz|\.(?:pdf|pptx|ppt|docx|doc|txt|md|vtt|srt))(?=$|[\s\)\]\},;:])",
    re.IGNORECASE,
)
_STRIP_ZH_ANSWER_RE = re.compile(r"(?:不含答案|无答案|空白版|题目版|带答案|含答案|有答案|解析版|答案版)")
_STRIP_FORMAT_TAG_RE = re.compile(
    r"(?:"
    r"\(\s*(?:pdf|powerpoint|pptx?|docx?|word)\s*\)|"
    r"\[\s*(?:pdf|powerpoint|pptx?|docx?|word)\s*\]|"
    r"\b(?:powerpoint|pptx|ppt|pdf|docx|doc|word|slides|version|file)\b"
    r")",
    re.IGNORECASE,
)
_PUNCT_KEEP_CJK_RE = re.compile(r"[^\w\u4e00-\u9fff]+")
_LEC_PREFIX_RE = re.compile(r"\blec(?:ture)?\s*0*(\d+)\b", re.IGNORECASE)
_WK_PREFIX_RE = re.compile(r"\b(?:wk|week)\s*0*(\d+)\b", re.IGNORECASE)
_LEADING_ZERO_NUM_RE = re.compile(r"\b0+(\d+)\b")
_TOKEN_RE = re.compile(r"[a-z0-9]+|[\u4e00-\u9fff]")


def _url_path_text(href: str) -> str:
    if not href:
        return ""
    return unquote(urlparse(href).path)


def _normalize_ascii_separators(text: str) -> str:
    return re.sub(r"[-_/]+", " ", text).strip()


def _combined_text(title: str, href: str) -> tuple[str, str]:
    raw = f"{title or ''} {_url_path_text(href)}".strip().lower()
    en_norm = _normalize_ascii_separators(raw)
    return raw, en_norm


def _slugify_section(title: str, fallback_index: int, max_len: int = 48) -> str:
    cleaned = re.sub(r'[<>:"/\\|?*\x00-\x1f]+', " ", (title or "").strip().lower())
    cleaned = re.sub(r"[^\w\u4e00-\u9fff-]+", "-", cleaned, flags=re.UNICODE)
    cleaned = cleaned.replace("_", "-")
    cleaned = re.sub(r"-{2,}", "-", cleaned).strip(".- ")
    if len(cleaned) > max_len:
        cleaned = cleaned[:max_len].strip(".- ")
    if not cleaned:
        cleaned = f"section-{fallback_index}"
    if cleaned in _WINDOWS_RESERVED_NAMES:
        cleaned = f"sec-{cleaned}"
    return cleaned


def _extract_extension_format(text: str) -> str | None:
    low = text.strip().lower()
    if not low:
        return None
    for ext, kind in _EXTENSION_TO_FORMAT:
        if low.endswith(ext) or re.search(re.escape(ext) + r"(?=$|[\s\)\]\},;:])", low):
            return kind
    return None


def _normalize_activity_type(raw_activity_type: str, href: str) -> str:
    act = (raw_activity_type or "").strip().lower()
    if not act and href:
        match = re.search(r"/mod/([a-z0-9_]+)/", href, re.IGNORECASE)
        if match:
            act = match.group(1).lower()
        elif "pluginfile.php" in href.lower():
            act = "resource"
    return act if act in VALID_ACTIVITY_TYPES else "unknown"


def normalize_canonical_key(title: str, href: str = "") -> str:
    """Normalize a resource title into a canonical grouping key."""
    source = (title or "").strip()
    if not source and href:
        source = Path(_url_path_text(href)).stem
    low = source.lower()
    low = _STRIP_EXT_RE.sub(" ", low)
    low = _STRIP_ZH_ANSWER_RE.sub(" ", low)

    # Normalize separators so hyphenated markers (e.g., 4-up, no-answers) match cleanly.
    work = _normalize_ascii_separators(low)
    work = _NEGATIVE_ANSWER_EN_RE.sub(" ", work)
    work = _POSITIVE_ANSWER_EN_RE.sub(" ", work)
    work = _LAYOUT_MARKER_RE.sub(" ", work)
    work = _STRIP_FORMAT_TAG_RE.sub(" ", work)
    work = _PUNCT_KEEP_CJK_RE.sub(" ", work).replace("_", " ")
    work = _LEC_PREFIX_RE.sub(r"lecture \1", work)
    work = _WK_PREFIX_RE.sub(r"week \1", work)
    work = _LEADING_ZERO_NUM_RE.sub(r"\1", work)
    work = re.sub(r"\s+", " ", work).strip()

    if work:
        return work

    fallback = _PUNCT_KEEP_CJK_RE.sub(" ", _STRIP_EXT_RE.sub(" ", low)).replace("_", " ")
    fallback = re.sub(r"\s+", " ", fallback).strip()
    return fallback or "item"


def classify_answer_tier(title: str, href: str = "") -> str:
    """Classify answer status as ``no_answers``, ``with_answers``, or ``neutral``."""
    raw, en_norm = _combined_text(title, href)
    if _NEGATIVE_ANSWER_ZH_RE.search(raw) or _NEGATIVE_ANSWER_EN_RE.search(en_norm):
        return "no_answers"
    if _POSITIVE_ANSWER_ZH_RE.search(raw) or _POSITIVE_ANSWER_EN_RE.search(en_norm):
        return "with_answers"
    return "neutral"


def classify_format_kind(
    title: str,
    href: str = "",
    activity_type: str = "",
    type_hint: str = "",
) -> str:
    """Infer normalized format kind from Moodle activity metadata, URL, and title."""
    act = (activity_type or "").strip().lower()
    hint = (type_hint or "").strip().lower()
    href_low = unquote(href or "").strip().lower()
    path_low = _url_path_text(href).lower()
    title_low = (title or "").strip().lower()

    if "/mod/quiz/" in href_low or act == "quiz":
        return "quiz"
    if "/mod/folder/" in href_low or act == "folder":
        return "folder"
    if "/mod/lti/" in href_low or act == "lti" or _MEDIA_URL_RE.search(href_low):
        return "media"
    if "/mod/page/" in href_low or "/mod/book/" in href_low or act in {"page", "book"}:
        return "web_page"

    for candidate in (path_low, title_low):
        ext_kind = _extract_extension_format(candidate)
        if ext_kind:
            return ext_kind

    if hint:
        hint_ext = _extract_extension_format(hint if hint.startswith(".") else f".{hint}")
        if hint_ext:
            return hint_ext

    hint_norm = _normalize_ascii_separators(f"{title_low} {hint}")
    if re.search(r"\b(?:pdf)\b", hint_norm):
        return "pdf"
    if re.search(r"\b(?:powerpoint|pptx|ppt)\b", hint_norm):
        return "pptx"
    if re.search(r"\b(?:word|docx|doc)\b", hint_norm):
        return "docx"
    if re.search(r"\b(?:echo360|panopto|video|recording|stream)\b", hint_norm):
        return "media"

    if "/mod/assign/" in href_low or "/mod/url/" in href_low or act in {"assign", "url"}:
        return "web_page"
    return "unknown"


def classify_low_value(title: str, href: str = "", activity_type: str = "") -> str | None:
    """Return an explicit skip reason for boilerplate/archives, or ``None`` for study items."""
    if classify_format_kind(title, href, activity_type=activity_type) == "archive":
        return "Raw archive/installer skipped by default"

    raw_title = (title or "").strip().lower()
    en_title = _normalize_ascii_separators(raw_title)
    if _PROTECTED_STUDY_ZH_RE.search(raw_title) or _PROTECTED_STUDY_EN_RE.search(en_title):
        return None

    act = (activity_type or "").strip().lower()
    href_low = (href or "").lower()
    if act == "feedback" or "/mod/feedback/" in href_low:
        return "Administrative boilerplate: evaluation/feedback survey"

    for pattern, reason in _LOW_VALUE_RULES:
        if pattern.search(en_title):
            return reason
    return None


def _has_layout_penalty(title: str, href: str = "") -> bool:
    _, en_norm = _combined_text(title, href)
    return bool(_LAYOUT_MARKER_RE.search(en_norm))


def _priority_tuple(
    answer_tier: str,
    format_kind: str,
    has_layout_penalty: bool,
    position: int,
) -> tuple[int, int, int, int]:
    return (
        ANSWER_SCORE.get(answer_tier, 0),
        FORMAT_SCORE.get(format_kind, 5),
        -15 if has_layout_penalty else 10,
        -position,
    )


def _normalize_href(href: str) -> str:
    cleaned = (href or "").strip()
    if cleaned == "#":
        return ""
    return cleaned


def triage_module_sections(
    sections: list[dict[str, Any]],
    module_url: str = "",
    module_title: str = "",
) -> dict[str, Any]:
    """Triage Moodle course sections and build the ``materials-manifest.json`` structure."""
    sections_out: list[dict[str, Any]] = []
    seen_href_target: dict[str, str] = {}
    used_id_sec_indices: set[int] = set()

    for sec_pos, raw_sec in enumerate(sections, start=1):
        sec_index = int(raw_sec.get("index", sec_pos))
        id_sec_index = sec_index
        while id_sec_index in used_id_sec_indices:
            id_sec_index += 1
        used_id_sec_indices.add(id_sec_index)

        sec_title = str(raw_sec.get("title", "") or f"Section {sec_index}")
        sec_summary = str(raw_sec.get("summary", "") or "")
        sec_slug = _slugify_section(sec_title, sec_index)

        items_out: list[dict[str, Any]] = []
        canonical_groups: dict[str, list[tuple[int, dict[str, Any], bool]]] = defaultdict(list)

        for item_pos, raw_item in enumerate(raw_sec.get("items") or [], start=1):
            title = str(raw_item.get("title", "") or "")
            href = str(raw_item.get("href", "") or "")
            raw_act = str(raw_item.get("activity_type", "") or "").strip().lower()
            activity_type = _normalize_activity_type(raw_act, href)
            type_hint = str(raw_item.get("type_hint", "") or "")

            format_kind = classify_format_kind(
                title,
                href,
                activity_type=raw_act or activity_type,
                type_hint=type_hint,
            )
            answer_tier = classify_answer_tier(title, href)
            canonical_key = normalize_canonical_key(title, href)

            record: dict[str, Any] = {
                "id": f"sec{id_sec_index:02d}-item{item_pos:02d}",
                "title": title,
                "href": href,
                "activity_type": activity_type,
                "format_kind": format_kind,
                "answer_tier": answer_tier,
                "canonical_key": canonical_key,
                "status": "selected",
                "reason": "",
                "superseded_by": None,
                "local_path": None,
                "sha256": None,
            }
            items_out.append(record)

            if raw_act == "quiz" or "/mod/quiz/" in href.lower() or format_kind == "quiz":
                record["status"] = "skipped_quiz_assessment"
                record["reason"] = "Quiz/assessment is never automated or attempted (read-only boundary)"
                continue

            if format_kind == "media":
                record["status"] = "skipped_video_no_download"
                record["reason"] = (
                    "Protected/embedded media not downloaded; "
                    "check transcript via captions or use manual live transcriber"
                )
                continue

            if format_kind == "folder":
                record["status"] = "expand_folder"
                record["reason"] = "Expand Moodle folder and triage contained files"
                continue

            low_reason = classify_low_value(title, href, activity_type=raw_act or activity_type)
            if low_reason is not None:
                record["status"] = "skipped_low_value"
                record["reason"] = low_reason
                continue

            canonical_groups[canonical_key].append((item_pos, record, _has_layout_penalty(title, href)))

        # Resolve intra-section duplicate hrefs across different canonical keys if any.
        best_by_href: dict[str, tuple[tuple[int, int, int, int], dict[str, Any]]] = {}
        for entries in canonical_groups.values():
            for pos, rec, layout_pen in entries:
                norm_href = _normalize_href(rec["href"])
                if not norm_href:
                    continue
                score = _priority_tuple(rec["answer_tier"], rec["format_kind"], layout_pen, pos)
                prev = best_by_href.get(norm_href)
                if prev is None or score > prev[0]:
                    best_by_href[norm_href] = (score, rec)

        for _, entries in canonical_groups.items():
            active: list[tuple[int, dict[str, Any], bool]] = []
            for pos, rec, layout_pen in entries:
                norm_href = _normalize_href(rec["href"])
                if norm_href and best_by_href[norm_href][1]["id"] != rec["id"]:
                    winner_rec = best_by_href[norm_href][1]
                    target_id = seen_href_target.get(norm_href, winner_rec["id"])
                    rec["status"] = "skipped_format_duplicate"
                    rec["superseded_by"] = target_id
                    rec["reason"] = f"Duplicate href already covered by {target_id}"
                else:
                    active.append((pos, rec, layout_pen))

            if not active:
                continue

            scored = sorted(
                active,
                key=lambda entry: _priority_tuple(
                    entry[1]["answer_tier"],
                    entry[1]["format_kind"],
                    entry[2],
                    entry[0],
                ),
                reverse=True,
            )
            _, winner, _ = scored[0]
            winner_ans_score = ANSWER_SCORE.get(winner["answer_tier"], 0)
            winner_href = _normalize_href(winner["href"])

            if winner_href and winner_href in seen_href_target:
                effective_target_id = seen_href_target[winner_href]
                winner["status"] = "skipped_format_duplicate"
                winner["superseded_by"] = effective_target_id
                winner["reason"] = f"Duplicate href already covered by {effective_target_id}"
            else:
                effective_target_id = winner["id"]
                winner["status"] = "selected"
                winner["superseded_by"] = None
                winner["reason"] = (
                    f"Best available version (answer_tier={winner['answer_tier']}, "
                    f"format={winner['format_kind']})"
                )
                if winner_href:
                    seen_href_target[winner_href] = effective_target_id

            for _, loser, _ in scored[1:]:
                loser_ans_score = ANSWER_SCORE.get(loser["answer_tier"], 0)
                loser["superseded_by"] = effective_target_id
                if winner_ans_score > loser_ans_score:
                    loser["status"] = "skipped_no_answers_superseded"
                    loser["reason"] = (
                        f"Superseded by {effective_target_id} "
                        f"({winner['answer_tier']} > {loser['answer_tier']})"
                    )
                else:
                    loser["status"] = "skipped_format_duplicate"
                    loser["reason"] = (
                        f"Superseded by {effective_target_id} "
                        f"(higher priority {winner['format_kind']} / full layout)"
                    )
                loser_href = _normalize_href(loser["href"])
                if loser_href and loser_href not in seen_href_target:
                    seen_href_target[loser_href] = effective_target_id

        sections_out.append(
            {
                "index": sec_index,
                "title": sec_title,
                "slug": sec_slug,
                "summary": sec_summary,
                "items": items_out,
            }
        )

    stats: dict[str, int] = {"total": 0, **{key: 0 for key in STATS_STATUS_KEYS}}
    for sec in sections_out:
        for item in sec["items"]:
            stats["total"] += 1
            status = item["status"]
            if status in stats:
                stats[status] += 1

    return {
        "module_url": module_url,
        "module_title": module_title,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "sections": sections_out,
        "stats": stats,
    }


def _shingle_text(text: str) -> set[tuple[str, ...]]:
    tokens = _TOKEN_RE.findall((text or "").lower())
    if not tokens:
        return set()
    if len(tokens) >= 5:
        return {tuple(tokens[i : i + 5]) for i in range(len(tokens) - 4)}
    shingles: set[tuple[str, ...]] = {(tok,) for tok in tokens}
    compact = "".join(tokens)
    if len(compact) >= 3:
        shingles.update((f"c:{compact[i : i + 3]}",) for i in range(len(compact) - 2))
    return shingles


def _jaccard_similarity(a: set[tuple[str, ...]], b: set[tuple[str, ...]]) -> float:
    if not a or not b:
        return 0.0
    union_len = len(a | b)
    if union_len == 0:
        return 0.0
    return len(a & b) / union_len


def deduplicate_extracted_texts(
    items: list[dict[str, Any]],
    threshold: float = 0.85,
) -> list[dict[str, Any]]:
    """Deduplicate ``selected`` items within each section using 5-gram Jaccard similarity.

    Updates matching duplicate items in place with ``skipped_content_duplicate`` and
    returns ``items``.
    """
    by_section: dict[Any, list[tuple[int, dict[str, Any], set[tuple[str, ...]], str]]] = defaultdict(list)

    for idx, item in enumerate(items):
        if item.get("status", "selected") != "selected":
            continue
        text = str(item.get("extracted_text") or "").strip()
        if not text:
            continue
        shingles = _shingle_text(text)
        if not shingles:
            continue
        by_section[item.get("section_index", None)].append((idx, item, shingles, text))

    for group in by_section.values():
        ranked = sorted(
            group,
            key=lambda entry: (
                ANSWER_SCORE.get(str(entry[1].get("answer_tier", "neutral")), 0),
                FORMAT_SCORE.get(str(entry[1].get("format_kind", "unknown")), 5),
                len(entry[3]),
                -entry[0],
            ),
            reverse=True,
        )

        for i, (_, winner, winner_shingles, _) in enumerate(ranked):
            if winner.get("status", "selected") != "selected":
                continue
            for _, candidate, cand_shingles, _ in ranked[i + 1 :]:
                if candidate.get("status", "selected") != "selected":
                    continue
                sim = _jaccard_similarity(winner_shingles, cand_shingles)
                if sim >= threshold:
                    candidate["status"] = "skipped_content_duplicate"
                    candidate["superseded_by"] = winner.get("id")
                    candidate["reason"] = (
                        f"Near-identical text content (similarity={sim:.2f}) "
                        f"superseded by {winner.get('id')}"
                    )

    return items


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for triaging ``safe_browser.py links --json`` output."""
    parser = argparse.ArgumentParser(
        description="Triage Moodle module sections and emit materials-manifest.json."
    )
    parser.add_argument("--input", required=True, help="Path to links.json or sections JSON.")
    parser.add_argument("--output", default="", help="Optional output path for manifest JSON.")
    parser.add_argument("--module-url", default="", help="Override module URL.")
    parser.add_argument("--module-title", default="", help="Override module title.")
    args = parser.parse_args(argv)

    input_path = Path(args.input)
    payload = json.loads(input_path.read_text(encoding="utf-8"))

    if isinstance(payload, list):
        sections = payload
        module_url = args.module_url
        module_title = args.module_title
    elif isinstance(payload, dict):
        sections = payload.get("sections", [])
        module_url = args.module_url or str(payload.get("url", "") or "")
        module_title = args.module_title or str(payload.get("title", "") or "")
    else:
        raise ValueError("Input JSON must be an object with 'sections' or a list of sections.")

    manifest = triage_module_sections(
        sections,
        module_url=module_url,
        module_title=module_title,
    )
    rendered = json.dumps(manifest, ensure_ascii=False, indent=2)

    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered + "\n", encoding="utf-8")
    else:
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(encoding="utf-8")
        print(rendered)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
