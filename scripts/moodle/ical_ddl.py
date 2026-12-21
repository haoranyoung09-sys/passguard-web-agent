"""Pure-stdlib Moodle iCal (RFC 5545) deadline parser, tracker, and config CLI."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

DEFAULT_CONFIG_PATH = Path.home() / ".passguard-web-agent" / "moodle_config.json"

_ICS_ESCAPE_RE = re.compile(r"\\([nN,;\\])")
_ICS_ESCAPE_MAP = {
    "n": "\n",
    "N": "\n",
    ",": ",",
    ";": ";",
    "\\": "\\",
}
_DATE_RE = re.compile(r"^(\d{4})(\d{2})(\d{2})$")
_DATETIME_RE = re.compile(r"^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})(Z)?$")


def _resolve_config_path(config_path: Path | None = None) -> Path:
    return Path(config_path) if config_path is not None else DEFAULT_CONFIG_PATH


def load_moodle_config(config_path: Path | None = None) -> dict[str, Any]:
    """Load Moodle toolkit configuration JSON; return `{}` when missing."""
    target = _resolve_config_path(config_path)
    if not target.exists():
        return {}
    raw = target.read_text(encoding="utf-8").strip()
    if not raw:
        return {}
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError(f"Moodle config at {target} must be a JSON object.")
    return data


def save_moodle_config(updates: dict[str, Any], config_path: Path | None = None) -> Path:
    """Merge `updates` into existing Moodle config JSON and persist safely."""
    target = _resolve_config_path(config_path)
    existing = load_moodle_config(target) if target.exists() else {}
    merged = dict(existing)
    merged.update(updates)

    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(
        json.dumps(merged, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    if os.name == "posix":
        os.chmod(target, 0o600)
    return target


def _unfold_ics_lines(ics_text: str) -> list[str]:
    unfolded = re.sub(r"\r?\n[ \t]", "", ics_text.lstrip("\ufeff"))
    return unfolded.splitlines()


def _unescape_ics_text(value: str) -> str:
    return _ICS_ESCAPE_RE.sub(lambda m: _ICS_ESCAPE_MAP[m.group(1)], value)


def _split_unquoted(text: str, sep: str, max_splits: int = -1) -> list[str]:
    parts: list[str] = []
    current: list[str] = []
    in_quotes = False
    splits = 0

    for ch in text:
        if ch == '"':
            in_quotes = not in_quotes
            current.append(ch)
        elif ch == sep and not in_quotes and (max_splits < 0 or splits < max_splits):
            parts.append("".join(current))
            current = []
            splits += 1
        else:
            current.append(ch)

    parts.append("".join(current))
    return parts


def _split_ics_categories(value: str) -> list[str]:
    items: list[str] = []
    buf: list[str] = []
    escaped = False

    for ch in value:
        if escaped:
            buf.append("\\" + ch)
            escaped = False
        elif ch == "\\":
            escaped = True
        elif ch == ",":
            cleaned = _unescape_ics_text("".join(buf)).strip()
            if cleaned:
                items.append(cleaned)
            buf = []
        else:
            buf.append(ch)

    if escaped:
        buf.append("\\")
    cleaned = _unescape_ics_text("".join(buf)).strip()
    if cleaned:
        items.append(cleaned)
    return items


def _parse_ics_property(line: str) -> tuple[str, dict[str, str], str] | None:
    if ":" not in line:
        return None
    parts = _split_unquoted(line, ":", max_splits=1)
    if len(parts) != 2:
        return None
    header, value = parts
    header_parts = _split_unquoted(header, ";")
    prop_name = header_parts[0].strip().upper()
    if not prop_name:
        return None

    params: dict[str, str] = {}
    for raw_param in header_parts[1:]:
        if "=" not in raw_param:
            continue
        k, v = raw_param.split("=", 1)
        key = k.strip().upper()
        val = v.strip()
        if len(val) >= 2 and val.startswith('"') and val.endswith('"'):
            val = val[1:-1]
        if key:
            params[key] = val
    return prop_name, params, value


def _parse_ics_datetime(
    raw_value: str, params: dict[str, str]
) -> tuple[str, bool, str, str] | None:
    cleaned = raw_value.strip()
    if not cleaned:
        return None

    tzid = params.get("TZID", "").strip()
    value_type = params.get("VALUE", "").strip().upper()

    date_match = _DATE_RE.match(cleaned)
    if value_type == "DATE" or date_match:
        if not date_match:
            return None
        year, month, day = (int(g) for g in date_match.groups())
        try:
            dt = datetime(year, month, day, 0, 0, 0, tzinfo=timezone.utc)
        except ValueError:
            return None
        return dt.strftime("%Y-%m-%dT%H:%M:%SZ"), True, tzid, ""

    dt_match = _DATETIME_RE.match(cleaned)
    if not dt_match:
        return None

    year, month, day, hour, minute, second = (int(g) for g in dt_match.groups()[:6])
    is_utc_z = dt_match.group(7) == "Z"

    try:
        naive = datetime(year, month, day, hour, minute, second)
    except ValueError:
        return None

    if is_utc_z:
        utc_dt = naive.replace(tzinfo=timezone.utc)
        return utc_dt.strftime("%Y-%m-%dT%H:%M:%SZ"), False, tzid or "UTC", ""

    if tzid:
        tz_warning = ""
        try:
            tz: Any = ZoneInfo(tzid)
        except (ZoneInfoNotFoundError, KeyError, ValueError, OSError):
            tz = timezone.utc
            if tzid.upper() not in {"UTC", "GMT", "ETC/UTC"}:
                tz_warning = (
                    f"Unknown TZID '{tzid}'; fell back to UTC "
                    "(install 'tzdata' on Windows for exact DST)."
                )
        utc_dt = naive.replace(tzinfo=tz).astimezone(timezone.utc)
        return utc_dt.strftime("%Y-%m-%dT%H:%M:%SZ"), False, tzid, tz_warning

    utc_dt = naive.replace(tzinfo=timezone.utc)
    return utc_dt.strftime("%Y-%m-%dT%H:%M:%SZ"), False, "", ""


def parse_ics_events(ics_text: str) -> list[dict[str, Any]]:
    """Parse `VEVENT` entries from an RFC 5545 iCalendar string using pure stdlib."""
    events: list[dict[str, Any]] = []
    component_stack: list[str] = []
    current: dict[str, Any] | None = None

    for raw_line in _unfold_ics_lines(ics_text):
        line = raw_line.strip("\r\n")
        if not line.strip():
            continue

        parsed = _parse_ics_property(line)
        if parsed is None:
            continue
        prop, params, val = parsed

        if prop == "BEGIN":
            comp = val.strip().upper()
            component_stack.append(comp)
            if comp == "VEVENT" and component_stack.count("VEVENT") == 1:
                current = {
                    "uid": "",
                    "summary": "",
                    "description": "",
                    "categories": [],
                    "location": "",
                    "start_dt": "",
                    "end_dt": "",
                    "all_day": False,
                    "tzid": "",
                }
            continue

        if prop == "END":
            comp = val.strip().upper()
            if comp == "VEVENT" and current is not None and component_stack and component_stack[-1] == "VEVENT":
                if current["start_dt"]:
                    events.append(current)
                current = None
            if component_stack and component_stack[-1] == comp:
                component_stack.pop()
            elif comp in component_stack:
                while component_stack and component_stack[-1] != comp:
                    component_stack.pop()
                if component_stack:
                    component_stack.pop()
            continue

        if current is None or not component_stack or component_stack[-1] != "VEVENT":
            continue

        if prop == "UID":
            current["uid"] = _unescape_ics_text(val).strip()
        elif prop == "SUMMARY":
            current["summary"] = _unescape_ics_text(val).strip()
        elif prop == "DESCRIPTION":
            current["description"] = _unescape_ics_text(val).strip()
        elif prop == "LOCATION":
            current["location"] = _unescape_ics_text(val).strip()
        elif prop == "CATEGORIES":
            current["categories"].extend(_split_ics_categories(val))
        elif prop == "DTSTART":
            dt_info = _parse_ics_datetime(val, params)
            if dt_info is not None:
                start_iso, all_day, tzid, tz_warning = dt_info
                current["start_dt"] = start_iso
                current["all_day"] = all_day
                current["tzid"] = tzid
                if tz_warning:
                    current["tz_warning"] = tz_warning
        elif prop == "DTEND":
            dt_info = _parse_ics_datetime(val, params)
            if dt_info is not None:
                end_iso, _, _, tz_warning = dt_info
                current["end_dt"] = end_iso
                if tz_warning and "tz_warning" not in current:
                    current["tz_warning"] = tz_warning

    return events


def _parse_iso_utc(iso_str: str) -> datetime | None:
    if not iso_str:
        return None
    try:
        dt = datetime.fromisoformat(iso_str.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _compute_urgency(start_dt: datetime, now: datetime) -> str:
    delta = start_dt - now
    if delta < timedelta(0):
        return "OVERDUE"
    if delta <= timedelta(hours=24):
        return "TODAY"
    if delta <= timedelta(hours=72):
        return "3 DAYS"
    if delta <= timedelta(hours=168):
        return "7 DAYS"
    return "UPCOMING"


def filter_upcoming_events(
    events: list[dict[str, Any]],
    now: datetime,
    days: int = 14,
    course: str = "",
) -> list[dict[str, Any]]:
    """Filter events within `[now - 1d, now + days]` and annotate urgency labels."""
    utc_now = (
        now.replace(tzinfo=timezone.utc)
        if now.tzinfo is None
        else now.astimezone(timezone.utc)
    )
    window_start = utc_now - timedelta(days=1)
    window_end = utc_now + timedelta(days=max(0, int(days)))
    course_needle = course.strip().lower()

    matched: list[tuple[datetime, str, dict[str, Any]]] = []
    for ev in events:
        start_dt = _parse_iso_utc(str(ev.get("start_dt", "")))
        if start_dt is None:
            continue
        if not (window_start <= start_dt <= window_end):
            continue

        categories = ev.get("categories") or []
        if isinstance(categories, (list, tuple)):
            cat_text = " ".join(str(c) for c in categories)
        else:
            cat_text = str(categories)
        summary = str(ev.get("summary", ""))

        if course_needle:
            haystack = f"{cat_text} {summary}".lower()
            if course_needle not in haystack:
                continue

        enriched = dict(ev)
        enriched["urgency"] = _compute_urgency(start_dt, utc_now)
        matched.append((start_dt, summary.lower(), enriched))

    matched.sort(key=lambda entry: (entry[0], entry[1]))
    return [entry[2] for entry in matched]


def _escape_md_cell(text: str) -> str:
    return " ".join(str(text).replace("|", "\\|").splitlines()).strip()


def _format_due_utc(event: dict[str, Any]) -> str:
    raw = str(event.get("start_dt", ""))
    dt = _parse_iso_utc(raw)
    if dt is None:
        return raw
    if event.get("all_day"):
        return dt.strftime("%Y-%m-%d (all-day)")
    return dt.strftime("%Y-%m-%d %H:%M")


def format_deadlines_markdown(events: list[dict[str, Any]]) -> str:
    """Format upcoming deadline events as a clean Markdown table."""
    if not events:
        return "No upcoming deadlines found."

    lines = [
        "| Urgency | Due (UTC) | Course | Event |",
        "| --- | --- | --- | --- |",
    ]
    for ev in events:
        urgency = _escape_md_cell(str(ev.get("urgency", "")))
        due = _escape_md_cell(_format_due_utc(ev))
        categories = ev.get("categories") or []
        if isinstance(categories, (list, tuple)):
            course_str = ", ".join(str(c) for c in categories if str(c).strip())
        else:
            course_str = str(categories).strip()
        course_cell = _escape_md_cell(course_str or "-")
        summary_cell = _escape_md_cell(str(ev.get("summary", "") or "(untitled)"))
        lines.append(f"| {urgency} | {due} | {course_cell} | {summary_cell} |")

    return "\n".join(lines)


def _validate_http_url(url: str) -> str:
    parsed = urlparse(url.strip())
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
        raise ValueError(
            f"Unsupported URL scheme '{parsed.scheme or '(none)'}'. Only http/https URLs are allowed."
        )
    return url.strip()


def _fetch_ics_from_url(url: str, timeout: int = 20) -> str:
    safe_url = _validate_http_url(url)
    req = urllib.request.Request(
        safe_url,
        headers={"User-Agent": "PassGuard-Moodle-DDL/1.0"},
        method="GET",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw_bytes = resp.read()
    return raw_bytes.decode("utf-8", errors="replace")


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for configuring Moodle iCal URL and listing upcoming deadlines."""
    parser = argparse.ArgumentParser(
        description="Pure-stdlib Moodle iCal deadline tracker."
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    cfg_parser = subparsers.add_parser(
        "configure", help="Save Moodle iCal URL or notes root into config JSON."
    )
    cfg_parser.add_argument("--ical-url", default=None, help="Moodle calendar export URL (http/https).")
    cfg_parser.add_argument("--notes-root", default=None, help="Local notes root directory path.")
    cfg_parser.add_argument("--config", default=None, help="Optional override config JSON path.")

    up_parser = subparsers.add_parser(
        "upcoming", help="Show upcoming and recently overdue deadlines."
    )
    up_parser.add_argument("--days", type=int, default=14, help="Lookahead window in days (default: 14).")
    up_parser.add_argument("--course", default="", help="Case-insensitive course filter.")
    up_parser.add_argument("--ics-file", default=None, help="Local .ics file path (highest priority).")
    up_parser.add_argument("--ical-url", default=None, help="Remote .ics http(s) URL.")
    up_parser.add_argument("--config", default=None, help="Optional override config JSON path.")
    up_parser.add_argument(
        "--format",
        choices=("markdown", "json"),
        default="markdown",
        help="Output format (default: markdown).",
    )

    args = parser.parse_args(argv)

    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(encoding="utf-8")

    if args.command == "configure":
        updates: dict[str, Any] = {}
        if args.ical_url is not None:
            try:
                updates["ical_url"] = _validate_http_url(args.ical_url)
            except ValueError as exc:
                print(f"Error: {exc}", file=sys.stderr)
                return 2
        if args.notes_root is not None:
            updates["notes_root"] = str(args.notes_root)
        cfg_path = Path(args.config) if args.config else None
        saved = save_moodle_config(updates, config_path=cfg_path)
        print(f"Saved Moodle config to {saved}")
        return 0

    # Command: upcoming
    try:
        if args.ics_file:
            ics_path = Path(args.ics_file)
            ics_text = ics_path.read_text(encoding="utf-8", errors="replace")
        else:
            cfg_path = Path(args.config) if args.config else None
            cfg = load_moodle_config(cfg_path)
            ical_url = (
                args.ical_url
                or os.environ.get("MOODLE_ICAL_URL", "").strip()
                or str(cfg.get("ical_url", "")).strip()
            )
            if not ical_url:
                print(
                    "Error: No iCal source provided. Pass --ics-file, --ical-url, "
                    "set MOODLE_ICAL_URL, or run 'configure --ical-url ...'.",
                    file=sys.stderr,
                )
                return 2
            ics_text = _fetch_ics_from_url(ical_url)
    except (OSError, ValueError, urllib.error.URLError) as exc:
        print(f"Error loading iCal data: {exc}", file=sys.stderr)
        return 1

    events = parse_ics_events(ics_text)
    upcoming = filter_upcoming_events(
        events,
        now=datetime.now(timezone.utc),
        days=args.days,
        course=args.course,
    )

    tz_warnings = sorted({str(ev["tz_warning"]) for ev in upcoming if ev.get("tz_warning")})
    for warning in tz_warnings:
        print(f"Warning: {warning}", file=sys.stderr)

    if args.format == "json":
        print(json.dumps(upcoming, ensure_ascii=False, indent=2))
    else:
        print(format_deadlines_markdown(upcoming))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
