"""Moodle study toolkit modules for PassGuard Web Agent."""

from .extract_material import extract_docx_stdlib, extract_file, parse_vtt_or_srt
from .ical_ddl import (
    filter_upcoming_events,
    format_deadlines_markdown,
    load_moodle_config,
    parse_ics_events,
    save_moodle_config,
)
from .lecture_transcribe import (
    VISUAL_CUE_PATTERNS,
    TranscriptWriter,
    check_audio_dependencies,
    detect_visual_cues,
    format_timestamp,
    list_loopback_devices,
    record_loopback_session,
    select_whisper_device,
)
from .module_scaffold import (
    DEFAULT_NOTES_ROOT,
    scaffold_module_folder,
    slugify_segment,
)
from .triage import (
    classify_answer_tier,
    classify_format_kind,
    classify_low_value,
    deduplicate_extracted_texts,
    normalize_canonical_key,
    triage_module_sections,
)

__all__ = [
    "DEFAULT_NOTES_ROOT",
    "TranscriptWriter",
    "VISUAL_CUE_PATTERNS",
    "check_audio_dependencies",
    "classify_answer_tier",
    "classify_format_kind",
    "classify_low_value",
    "deduplicate_extracted_texts",
    "detect_visual_cues",
    "extract_docx_stdlib",
    "extract_file",
    "filter_upcoming_events",
    "format_deadlines_markdown",
    "format_timestamp",
    "list_loopback_devices",
    "load_moodle_config",
    "normalize_canonical_key",
    "parse_ics_events",
    "parse_vtt_or_srt",
    "record_loopback_session",
    "save_moodle_config",
    "scaffold_module_folder",
    "select_whisper_device",
    "slugify_segment",
    "triage_module_sections",
]
