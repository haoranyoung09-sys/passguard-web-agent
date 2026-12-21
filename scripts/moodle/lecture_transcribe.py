"""Manual-viewing Windows live lecture audio transcriber.

Strictly user-initiated study companion that captures Windows WASAPI loopback
audio while the user manually watches a lecture in their browser. It never
automates browser/video playback and never downloads or rips streaming media.
"""

from __future__ import annotations

import argparse
import importlib
import json
import re
import sys
import tempfile
import wave
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

try:
    from .ical_ddl import load_moodle_config
    from .module_scaffold import DEFAULT_NOTES_ROOT, slugify_segment
except ImportError:  # pragma: no cover - direct script execution fallback
    from ical_ddl import load_moodle_config
    from module_scaffold import DEFAULT_NOTES_ROOT, slugify_segment

_VISUAL_CUE_PHRASES: tuple[str, ...] = (
    "on this slide",
    "on the slide",
    "as you can see",
    "this diagram",
    "this graph",
    "this figure",
    "this chart",
    "this equation",
    "this formula",
    "this table",
    "on the board",
    "look at the screen",
    "shown here",
    "as shown",
    "如图所示",
    "看这张图",
    "看屏幕",
    "这个公式",
    "这张幻灯片",
)


def _compile_visual_cue_pattern(phrase: str) -> re.Pattern[str]:
    if phrase.isascii():
        return re.compile(rf"\b{re.escape(phrase)}\b", re.IGNORECASE)
    return re.compile(re.escape(phrase))


VISUAL_CUE_PATTERNS: list[re.Pattern[str]] = [
    _compile_visual_cue_pattern(phrase) for phrase in _VISUAL_CUE_PHRASES
]

_PERSONAL_STUDY_NOTICE = (
    "> Personal study notes only — manually recorded while watching; "
    "do not redistribute copyrighted course audio/transcripts."
)


def detect_visual_cues(text: str) -> list[str]:
    """Return deduplicated matched visual-cue phrases found in text, preserving order."""
    if not text:
        return []
    hits: list[tuple[int, str]] = []
    for pattern in VISUAL_CUE_PATTERNS:
        for match in pattern.finditer(text):
            hits.append((match.start(), match.group(0).lower()))
    hits.sort(key=lambda item: item[0])

    seen: set[str] = set()
    ordered: list[str] = []
    for _, phrase in hits:
        if phrase not in seen:
            seen.add(phrase)
            ordered.append(phrase)
    return ordered


def format_timestamp(seconds: float) -> str:
    """Format non-negative seconds as MM:SS (< 3600) or HH:MM:SS (>= 3600)."""
    total = max(0, int(seconds))
    hours, rem = divmod(total, 3600)
    minutes, secs = divmod(rem, 60)
    if hours > 0:
        return f"{hours:02d}:{minutes:02d}:{secs:02d}"
    return f"{minutes:02d}:{secs:02d}"


class TranscriptWriter:
    """Streaming UTF-8 Markdown transcript writer with visual-cue checkpoint tracking."""

    def __init__(self, output_path: Path, course: str, title: str, model_name: str) -> None:
        self.output_path = Path(output_path)
        self.course = course
        self.title = title
        self.model_name = model_name
        self._visual_checkpoints: list[tuple[str, list[str], str]] = []
        self._header_written = False
        self._finalized = False

    def write_header(self) -> None:
        """Create parent directories, write the UTF-8 Markdown header, and flush."""
        self.output_path.parent.mkdir(parents=True, exist_ok=True)
        started_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        header = (
            f"# {self.title}\n\n"
            f"- **Course:** {self.course}\n"
            f"- **Started (UTC):** {started_utc}\n"
            f"- **Model:** {self.model_name}\n\n"
            f"{_PERSONAL_STUDY_NOTICE}\n\n"
            "## Live Transcript\n\n"
        )
        with self.output_path.open("w", encoding="utf-8") as fh:
            fh.write(header)
            fh.flush()
        self._header_written = True

    def append_segment(self, start_s: float, text: str) -> list[str]:
        """Clean, append, and flush a transcript segment; return detected visual cues."""
        cleaned = " ".join((text or "").split())
        if not cleaned:
            return []

        if not self._header_written and not self.output_path.exists():
            self.write_header()

        ts = format_timestamp(start_s)
        self.output_path.parent.mkdir(parents=True, exist_ok=True)
        with self.output_path.open("a", encoding="utf-8") as fh:
            fh.write(f"- [{ts}] {cleaned}\n")
            fh.flush()

        cues = detect_visual_cues(cleaned)
        if cues:
            self._visual_checkpoints.append((ts, cues, cleaned))
        return cues

    def finalize(self) -> int:
        """Idempotently append the Visual Checkpoints footer and return checkpoint count."""
        if self._finalized:
            return len(self._visual_checkpoints)

        self._finalized = True
        self.output_path.parent.mkdir(parents=True, exist_ok=True)
        completed_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        lines: list[str] = ["", "## Visual Checkpoints (回看画面提醒)", ""]
        if self._visual_checkpoints:
            for ts, cues, snippet in self._visual_checkpoints:
                cue_list = ", ".join(cues)
                lines.append(f"- [{ts}] ({cue_list}) {snippet}")
        else:
            lines.append("- None detected.")
        lines.extend(["", f"- **Completed (UTC):** {completed_utc}", ""])

        with self.output_path.open("a", encoding="utf-8") as fh:
            fh.write("\n".join(lines))
            fh.flush()
        return len(self._visual_checkpoints)


def check_audio_dependencies(
    importer: Callable[[str], Any] | None = None,
) -> tuple[bool, str]:
    """Verify optional pyaudiowpatch and faster_whisper dependencies are importable."""
    import_fn = importer or importlib.import_module
    missing: list[str] = []
    for module_name in ("pyaudiowpatch", "faster_whisper"):
        try:
            import_fn(module_name)
        except (ImportError, OSError):
            missing.append(module_name)

    if missing:
        names = ", ".join(missing)
        return (
            False,
            f"Missing optional audio dependencies: {names}. "
            "Install with: pip install pyaudiowpatch faster-whisper",
        )
    return (True, "ok")


def select_whisper_device(ctranslate2_module: Any = None) -> tuple[str, str]:
    """Select Whisper compute device and precision without crashing if ctranslate2 is absent."""
    mod = ctranslate2_module
    if mod is None:
        try:
            import ctranslate2 as mod  # type: ignore[import-not-found, no-redef]
        except Exception:
            return ("cpu", "int8")

    try:
        cuda_count = int(mod.get_cuda_device_count())
        if cuda_count > 0:
            return ("cuda", "float16")
    except Exception:
        pass
    return ("cpu", "int8")


def _extract_loopback_devices(pa: Any) -> list[dict[str, Any]]:
    devices: list[dict[str, Any]] = []
    if hasattr(pa, "get_loopback_device_info_generator"):
        for info in pa.get_loopback_device_info_generator():
            devices.append(dict(info))
        return devices

    count = int(pa.get_device_count())
    for idx in range(count):
        info = dict(pa.get_device_info_by_index(idx))
        if info.get("isLoopbackDevice"):
            devices.append(info)
    return devices


def list_loopback_devices(pyaudio_module: Any = None) -> list[dict[str, Any]]:
    """Return available Windows WASAPI loopback audio devices."""
    mod = pyaudio_module
    if mod is None:
        import pyaudiowpatch as mod  # type: ignore[import-not-found, no-redef]

    pa = mod.PyAudio()
    try:
        raw_devices = _extract_loopback_devices(pa)
        return [
            {
                "index": int(dev.get("index", -1)),
                "name": str(dev.get("name", "")),
                "defaultSampleRate": int(dev.get("defaultSampleRate", 48000)),
                "maxInputChannels": int(dev.get("maxInputChannels", 2)),
            }
            for dev in raw_devices
        ]
    finally:
        pa.terminate()


def _resolve_loopback_device(pa: Any, device_index: int | None) -> dict[str, Any]:
    if device_index is not None:
        return dict(pa.get_device_info_by_index(int(device_index)))

    if hasattr(pa, "get_default_wasapi_loopback"):
        default_dev = pa.get_default_wasapi_loopback()
        if default_dev:
            return dict(default_dev)

    candidates = _extract_loopback_devices(pa)
    if not candidates:
        raise RuntimeError(
            "No WASAPI loopback audio device found. Run 'list-devices' to inspect available devices."
        )
    return candidates[0]


def _write_temp_wav(
    frames: list[bytes],
    channels: int,
    sample_width: int,
    sample_rate: int,
) -> Path:
    with tempfile.NamedTemporaryFile(suffix=".wav", delete=False) as tmp:
        wav_path = Path(tmp.name)

    with wave.open(str(wav_path), "wb") as wf:
        wf.setnchannels(channels)
        wf.setsampwidth(sample_width)
        wf.setframerate(sample_rate)
        wf.writeframes(b"".join(frames))
    return wav_path


def record_loopback_session(
    output_path: Path,
    course: str,
    title: str,
    *,
    device_index: int | None = None,
    model_name: str = "base",
    language: str | None = "en",
    chunk_seconds: int = 15,
    max_chunks: int | None = None,
) -> dict[str, Any]:
    """Capture WASAPI loopback audio in rolling chunks and transcribe to Markdown."""
    ok, dep_msg = check_audio_dependencies()
    if not ok:
        raise RuntimeError(dep_msg)

    pyaudiowpatch = importlib.import_module("pyaudiowpatch")
    faster_whisper = importlib.import_module("faster_whisper")

    device, compute_type = select_whisper_device()
    model = faster_whisper.WhisperModel(model_name, device=device, compute_type=compute_type)

    pa = pyaudiowpatch.PyAudio()
    stream = None
    writer = TranscriptWriter(
        output_path=Path(output_path),
        course=course,
        title=title,
        model_name=model_name,
    )

    try:
        dev_info = _resolve_loopback_device(pa, device_index)
        sample_rate = max(8000, int(dev_info.get("defaultSampleRate", 48000)))
        channels = max(1, int(dev_info.get("maxInputChannels", 2)))
        sample_format = pyaudiowpatch.paInt16
        sample_width = int(pa.get_sample_size(sample_format))
        frames_per_buffer = 1024
        target_frames = sample_rate * max(1, int(chunk_seconds))

        stream = pa.open(
            format=sample_format,
            channels=channels,
            rate=sample_rate,
            frames_per_buffer=frames_per_buffer,
            input=True,
            input_device_index=int(dev_info["index"]),
        )

        writer.write_header()
        whisper_lang = None if language in (None, "", "auto") else language

        def _transcribe_chunk(chunk_frames: list[bytes], offset_s: float) -> None:
            if not chunk_frames:
                return
            wav_path = _write_temp_wav(chunk_frames, channels, sample_width, sample_rate)
            try:
                segments, _info = model.transcribe(
                    str(wav_path),
                    vad_filter=True,
                    language=whisper_lang,
                )
                for seg in segments:
                    seg_start = offset_s + float(getattr(seg, "start", 0.0) or 0.0)
                    seg_text = str(getattr(seg, "text", "") or "")
                    writer.append_segment(seg_start, seg_text)
            finally:
                try:
                    wav_path.unlink(missing_ok=True)
                except OSError:
                    pass

        elapsed_s = 0.0
        chunk_frames: list[bytes] = []
        collected_frames = 0
        chunks_done = 0

        try:
            while True:
                data = stream.read(frames_per_buffer, exception_on_overflow=False)
                if data:
                    chunk_frames.append(data)
                    collected_frames += frames_per_buffer
                if collected_frames >= target_frames:
                    pending_frames = chunk_frames
                    chunk_start_s = elapsed_s
                    elapsed_s += collected_frames / float(sample_rate)
                    chunk_frames = []
                    collected_frames = 0
                    _transcribe_chunk(pending_frames, chunk_start_s)
                    chunks_done += 1
                    if max_chunks is not None and chunks_done >= max_chunks:
                        break
        except KeyboardInterrupt:
            if chunk_frames:
                pending_frames = chunk_frames
                chunk_frames = []
                collected_frames = 0
                _transcribe_chunk(pending_frames, elapsed_s)
    finally:
        if stream is not None:
            try:
                stream.stop_stream()
            except Exception:
                pass
            try:
                stream.close()
            except Exception:
                pass
        try:
            pa.terminate()
        except Exception:
            pass
        checkpoint_count = writer.finalize() if writer._header_written else 0

    return {
        "ok": True,
        "output_path": str(writer.output_path),
        "visual_checkpoints": checkpoint_count,
    }


def _resolve_default_out_dir(course: str) -> Path:
    cfg = load_moodle_config()
    cfg_root = str(cfg.get("notes_root") or "").strip()
    notes_root = Path(cfg_root).expanduser() if cfg_root else DEFAULT_NOTES_ROOT
    return notes_root / slugify_segment(course) / "raw"


def _configure_utf8_stdio() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(encoding="utf-8")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "User-initiated Windows WASAPI loopback live lecture audio transcriber "
            "for manual study note-taking."
        )
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    subparsers.add_parser(
        "list-devices",
        help="List available Windows WASAPI loopback audio devices.",
    )

    rec = subparsers.add_parser(
        "record",
        help="Record and transcribe live loopback audio while watching a lecture.",
    )
    rec.add_argument("--course", required=True, help="Course slug or identifier.")
    rec.add_argument("--title", required=True, help="Lecture title for the transcript header.")
    rec.add_argument("--out", default=None, help="Output directory for the transcript Markdown file.")
    rec.add_argument("--device", type=int, default=None, help="WASAPI loopback device index.")
    rec.add_argument("--model", default="base", help="Faster-Whisper model name (default: base).")
    rec.add_argument("--language", default="en", help="Spoken language code or 'auto' (default: en).")
    rec.add_argument(
        "--chunk-seconds",
        type=int,
        default=15,
        help="Rolling capture chunk duration in seconds (default: 15).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for listing loopback devices and recording manual lecture transcripts."""
    _configure_utf8_stdio()
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "list-devices":
        try:
            pyaudiowpatch = importlib.import_module("pyaudiowpatch")
        except (ImportError, OSError):
            print(
                "Missing optional audio dependency: pyaudiowpatch. "
                "Install with: pip install pyaudiowpatch faster-whisper",
                file=sys.stderr,
            )
            return 2

        try:
            devices = list_loopback_devices(pyaudiowpatch)
        except Exception as exc:  # noqa: BLE001 - surface clean single-line CLI error
            print(f"Failed to list loopback audio devices: {exc}", file=sys.stderr)
            return 1

        print(json.dumps(devices, ensure_ascii=False, indent=2))
        return 0

    if args.command == "record":
        ok, dep_msg = check_audio_dependencies()
        if not ok:
            print(dep_msg, file=sys.stderr)
            return 2

        out_dir = Path(args.out).expanduser() if args.out else _resolve_default_out_dir(args.course)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        out_path = out_dir / f"{slugify_segment(args.title)}-{stamp}.md"

        try:
            result = record_loopback_session(
                output_path=out_path,
                course=args.course,
                title=args.title,
                device_index=args.device,
                model_name=args.model,
                language=args.language,
                chunk_seconds=args.chunk_seconds,
            )
        except Exception as exc:  # noqa: BLE001 - surface clean single-line CLI error
            print(f"Transcription session failed: {exc}", file=sys.stderr)
            return 1

        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
