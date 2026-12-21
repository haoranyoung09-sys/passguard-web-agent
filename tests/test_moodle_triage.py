"""Unit tests for smart Moodle courseware triage, deduplication, and manifest generation."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

from moodle.triage import (  # noqa: E402
    classify_answer_tier,
    classify_format_kind,
    classify_low_value,
    deduplicate_extracted_texts,
    normalize_canonical_key,
    triage_module_sections,
)

EXPECTED_STATS_KEYS = {
    "total",
    "selected",
    "skipped_low_value",
    "skipped_no_answers_superseded",
    "skipped_format_duplicate",
    "skipped_content_duplicate",
    "skipped_quiz_assessment",
    "skipped_video_no_download",
    "expand_folder",
}

EXPECTED_ITEM_KEYS = {
    "id",
    "title",
    "href",
    "activity_type",
    "format_kind",
    "answer_tier",
    "canonical_key",
    "status",
    "reason",
    "superseded_by",
    "local_path",
    "sha256",
}


class TestMoodleTriage(unittest.TestCase):
    def test_triage_prefers_answers_over_pdf_and_filters_noise(self) -> None:
        sections = [
            {
                "index": 1,
                "title": "Week 3: Workshop & Case Study",
                "summary": "Core workshop materials",
                "items": [
                    {
                        "title": "Week 3 Workshop - Case Study (No Answers).pdf",
                        "href": "https://moodle.nottingham.ac.uk/pluginfile.php/101/mod_resource/content/1/case_no_answers.pdf",
                        "activity_type": "resource",
                        "type_hint": "pdf",
                    },
                    {
                        "title": "Week 3 Workshop - Case Study (With Solutions).pptx",
                        "href": "https://moodle.nottingham.ac.uk/pluginfile.php/102/mod_resource/content/1/case_with_solutions.pptx",
                        "activity_type": "resource",
                        "type_hint": "pptx",
                    },
                    {
                        "title": "Week 3 Workshop - Case Study (4 slides per page handout).pdf",
                        "href": "https://moodle.nottingham.ac.uk/pluginfile.php/103/mod_resource/content/1/case_handout.pdf",
                        "activity_type": "resource",
                        "type_hint": "pdf",
                    },
                    {
                        "title": "Week 3 Welcome & Room Change Notice.pdf",
                        "href": "https://moodle.nottingham.ac.uk/pluginfile.php/104/mod_resource/content/1/room_change.pdf",
                        "activity_type": "resource",
                        "type_hint": "pdf",
                    },
                ],
            }
        ]

        manifest = triage_module_sections(
            sections,
            module_url="https://moodle.nottingham.ac.uk/course/view.php?id=42",
            module_title="COMP2001 Software Engineering",
        )

        self.assertEqual(manifest["module_url"], "https://moodle.nottingham.ac.uk/course/view.php?id=42")
        self.assertEqual(manifest["module_title"], "COMP2001 Software Engineering")
        self.assertTrue(manifest["generated_at"])
        self.assertEqual(set(manifest["stats"].keys()), EXPECTED_STATS_KEYS)
        self.assertEqual(len(manifest["sections"]), 1)

        items = manifest["sections"][0]["items"]
        self.assertEqual(len(items), 4)
        for item in items:
            self.assertEqual(set(item.keys()), EXPECTED_ITEM_KEYS)

        no_ans, with_sol, handout, notice = items
        self.assertEqual(with_sol["status"], "selected")
        self.assertEqual(with_sol["answer_tier"], "with_answers")
        self.assertIsNone(with_sol["superseded_by"])

        self.assertEqual(no_ans["answer_tier"], "no_answers")
        self.assertEqual(no_ans["status"], "skipped_no_answers_superseded")
        self.assertEqual(no_ans["superseded_by"], with_sol["id"])

        self.assertEqual(handout["answer_tier"], "neutral")
        self.assertIn(
            handout["status"],
            {"skipped_no_answers_superseded", "skipped_format_duplicate"},
        )
        self.assertEqual(handout["superseded_by"], with_sol["id"])

        self.assertEqual(notice["status"], "skipped_low_value")
        self.assertIsNone(notice["superseded_by"])
        self.assertEqual(manifest["stats"]["selected"], 1)
        self.assertEqual(manifest["stats"]["skipped_low_value"], 1)
        self.assertEqual(manifest["stats"]["total"], 4)

    def test_triage_prefers_pdf_over_pptx_and_docx_for_same_content(self) -> None:
        sections = [
            {
                "index": 1,
                "title": "Week 4: Trees",
                "summary": "",
                "items": [
                    {
                        "title": "Lecture 04 Trees.pptx",
                        "href": "https://moodle.nottingham.ac.uk/mod/resource/view.php?id=201",
                        "activity_type": "resource",
                        "type_hint": "pptx",
                    },
                    {
                        "title": "Lec 4 - Trees.pdf",
                        "href": "https://moodle.nottingham.ac.uk/mod/resource/view.php?id=202",
                        "activity_type": "resource",
                        "type_hint": "pdf",
                    },
                    {
                        "title": "Lecture 4 Trees (Accessible Handout).pdf",
                        "href": "https://moodle.nottingham.ac.uk/mod/resource/view.php?id=203",
                        "activity_type": "resource",
                        "type_hint": "pdf",
                    },
                    {
                        "title": "Lecture 4 Trees.docx",
                        "href": "https://moodle.nottingham.ac.uk/mod/resource/view.php?id=204",
                        "activity_type": "resource",
                        "type_hint": "docx",
                    },
                ],
            }
        ]

        manifest = triage_module_sections(sections)
        items = manifest["sections"][0]["items"]
        pptx_item, pdf_item, handout_pdf, docx_item = items

        self.assertEqual(pdf_item["status"], "selected")
        self.assertEqual(pdf_item["format_kind"], "pdf")
        for loser in (pptx_item, handout_pdf, docx_item):
            self.assertEqual(loser["status"], "skipped_format_duplicate")
            self.assertEqual(loser["superseded_by"], pdf_item["id"])
            self.assertEqual(loser["canonical_key"], pdf_item["canonical_key"])

        self.assertEqual(manifest["stats"]["selected"], 1)
        self.assertEqual(manifest["stats"]["skipped_format_duplicate"], 3)

    def test_triage_supports_chinese_answer_markers_and_expands_folders(self) -> None:
        sections = [
            {
                "index": 1,
                "title": "第2周：案例与练习",
                "summary": "",
                "items": [
                    {
                        "title": "案例分析-空白版.pdf",
                        "href": "https://moodle.nottingham.ac.uk/mod/resource/view.php?id=301",
                        "activity_type": "resource",
                        "type_hint": "pdf",
                    },
                    {
                        "title": "案例分析-带答案.pdf",
                        "href": "https://moodle.nottingham.ac.uk/mod/resource/view.php?id=302",
                        "activity_type": "resource",
                        "type_hint": "pdf",
                    },
                    {
                        "title": "Week 2 Seminar Files",
                        "href": "https://moodle.nottingham.ac.uk/mod/folder/view.php?id=303",
                        "activity_type": "folder",
                        "type_hint": "folder",
                    },
                    {
                        "title": "Week 2 Formative Quiz",
                        "href": "https://moodle.nottingham.ac.uk/mod/quiz/view.php?id=304",
                        "activity_type": "quiz",
                        "type_hint": "quiz",
                    },
                    {
                        "title": "Lecture 2 Echo360 Recording",
                        "href": "https://echo360.org.uk/lesson/abc-123/classroom",
                        "activity_type": "lti",
                        "type_hint": "lti",
                    },
                ],
            }
        ]

        manifest = triage_module_sections(sections)
        items = manifest["sections"][0]["items"]
        blank_zh, ans_zh, folder_item, quiz_item, video_item = items

        self.assertEqual(blank_zh["answer_tier"], "no_answers")
        self.assertEqual(blank_zh["status"], "skipped_no_answers_superseded")
        self.assertEqual(blank_zh["superseded_by"], ans_zh["id"])

        self.assertEqual(ans_zh["answer_tier"], "with_answers")
        self.assertEqual(ans_zh["status"], "selected")

        self.assertEqual(folder_item["format_kind"], "folder")
        self.assertEqual(folder_item["status"], "expand_folder")

        self.assertEqual(quiz_item["format_kind"], "quiz")
        self.assertEqual(quiz_item["status"], "skipped_quiz_assessment")

        self.assertEqual(video_item["format_kind"], "media")
        self.assertEqual(video_item["status"], "skipped_video_no_download")

    def test_post_extraction_content_deduplication_catches_renamed_copies(self) -> None:
        base_text = (
            "Binary search trees maintain the invariant that every node in the left subtree "
            "has a key strictly smaller than the parent node key and every node in the right "
            "subtree has a key strictly greater than the parent node key. Insertion and lookup "
            "take logarithmic time on average when the tree stays balanced across operations."
        )
        near_identical_text = (
            "Binary search trees maintain the invariant that every node in the left subtree "
            "has a key strictly smaller than the parent node key and every node in the right "
            "subtree has a key strictly greater than the parent node key. Insertion and lookup "
            "take logarithmic time on average when the tree stays balanced."
        )
        distinct_text = (
            "Dynamic programming solves optimization problems by breaking them into overlapping "
            "subproblems and storing intermediate results in a memoization table."
        )

        items = [
            {
                "id": "sec01-item01",
                "title": "TopicA_v1.pdf",
                "section_index": 1,
                "answer_tier": "neutral",
                "format_kind": "pdf",
                "status": "selected",
                "reason": "Best available version",
                "superseded_by": None,
                "extracted_text": base_text,
            },
            {
                "id": "sec01-item02",
                "title": "Final_Review_Deck.pptx",
                "section_index": 1,
                "answer_tier": "neutral",
                "format_kind": "pptx",
                "status": "selected",
                "reason": "Best available version",
                "superseded_by": None,
                "extracted_text": near_identical_text,
            },
            {
                "id": "sec02-item01",
                "title": "Cross_Section_Copy.pptx",
                "section_index": 2,
                "answer_tier": "neutral",
                "format_kind": "pptx",
                "status": "selected",
                "reason": "Best available version",
                "superseded_by": None,
                "extracted_text": near_identical_text,
            },
            {
                "id": "sec01-item03",
                "title": "Dynamic_Programming.pdf",
                "section_index": 1,
                "answer_tier": "neutral",
                "format_kind": "pdf",
                "status": "selected",
                "reason": "Best available version",
                "superseded_by": None,
                "extracted_text": distinct_text,
            },
        ]

        deduped = deduplicate_extracted_texts(items, threshold=0.85)
        self.assertEqual(deduped[0]["status"], "selected")
        self.assertEqual(deduped[1]["status"], "skipped_content_duplicate")
        self.assertEqual(deduped[1]["superseded_by"], "sec01-item01")
        self.assertIn("similarity=", deduped[1]["reason"])
        # Different section items must not be suppressed by section 1.
        self.assertEqual(deduped[2]["status"], "selected")
        # Distinct content in same section remains selected.
        self.assertEqual(deduped[3]["status"], "selected")

    def test_triage_cli_reads_links_json_and_writes_manifest(self) -> None:
        links_payload = {
            "ok": True,
            "url": "https://moodle.nottingham.ac.uk/course/view.php?id=99",
            "title": "COMP1001 Algorithms",
            "sections": [
                {
                    "index": 1,
                    "title": "Week 1: Introduction",
                    "summary": "Course overview",
                    "items": [
                        {
                            "title": "Module Outline & Syllabus.pdf",
                            "href": "https://moodle.nottingham.ac.uk/mod/resource/view.php?id=1",
                            "activity_type": "resource",
                            "type_hint": "pdf",
                        },
                        {
                            "title": "Campus Map.pdf",
                            "href": "https://moodle.nottingham.ac.uk/mod/resource/view.php?id=2",
                            "activity_type": "resource",
                            "type_hint": "pdf",
                        },
                    ],
                }
            ],
        }

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            in_path = tmp / "links.json"
            out_path = tmp / "manifest.json"
            in_path.write_text(json.dumps(links_payload, ensure_ascii=False), encoding="utf-8")

            proc = subprocess.run(
                [
                    sys.executable,
                    str(REPO_ROOT / "scripts" / "moodle" / "triage.py"),
                    "--input",
                    str(in_path),
                    "--output",
                    str(out_path),
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            manifest = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertEqual(manifest["module_url"], links_payload["url"])
            self.assertEqual(manifest["module_title"], links_payload["title"])
            self.assertEqual(manifest["stats"]["selected"], 1)
            self.assertEqual(manifest["stats"]["skipped_low_value"], 1)

    def test_edge_cases_negative_answer_precedence_duplicate_href_and_slugs(self) -> None:
        # "no answers" must never match "answers".
        self.assertEqual(classify_answer_tier("Lab 1 (No Answers).pdf"), "no_answers")
        self.assertEqual(classify_answer_tier("Lab 1 (Without Answers).pdf"), "no_answers")
        self.assertEqual(classify_answer_tier("Lab 1 (无答案).pdf"), "no_answers")
        self.assertEqual(classify_answer_tier("Lab 1 (不含答案).pdf"), "no_answers")
        self.assertEqual(classify_answer_tier("Lab 1 (With Answers).pdf"), "with_answers")
        self.assertEqual(classify_answer_tier("Lab 1 (解析版).pdf"), "with_answers")
        self.assertEqual(classify_answer_tier("Lab 1.pdf"), "neutral")

        # Study essentials must NOT be filtered out by low-value classifier.
        for keep_title in (
            "Course Syllabus.pdf",
            "Module Outline.pdf",
            "Course Overview.pdf",
            "Reading List.pdf",
            "Lecture 5 - Process Scheduling.pdf",
            "Workshop 2 - Case Study (Blank).pdf",
            "Past Paper 2024.pdf",
            "Revision Guide.pdf",
        ):
            self.assertIsNone(classify_low_value(keep_title), msg=f"Unexpectedly filtered: {keep_title}")

        # Boilerplate & raw archives MUST be filtered out.
        for skip_title, href in (
            ("Mitigating Circumstances Policy.pdf", ""),
            ("Harvard Referencing Guide.pdf", ""),
            ("Software Installation Guide.pdf", ""),
            ("Code Bundle.zip", "https://moodle.nottingham.ac.uk/pluginfile.php/1/code.zip"),
        ):
            self.assertIsNotNone(classify_low_value(skip_title, href), msg=f"Should filter: {skip_title}")

        # Canonical key normalization checks.
        self.assertEqual(
            normalize_canonical_key("Wk 03 - Trees (4-up).pdf"),
            normalize_canonical_key("Week 3: Trees (Printable).pptx"),
        )
        self.assertEqual(
            normalize_canonical_key("Lab 1 (Model Answer Key).pdf"),
            normalize_canonical_key("Lab 1.pdf"),
        )
        self.assertEqual(classify_format_kind("Slides", "https://moodle.nottingham.ac.uk/mod/page/view.php?id=5", "page"), "web_page")

        # Cross-section duplicate href (including alongside a lower-tier item) and Windows/CJK-safe section slug.
        shared_href = "https://moodle.nottingham.ac.uk/mod/resource/view.php?id=777"
        sections = [
            {
                "index": 1,
                "title": 'Week 1: <Intro> / "Basics"?*',
                "items": [
                    {"title": "Intro Slides (With Answers).pdf", "href": shared_href, "activity_type": "resource"}
                ],
            },
            {
                "index": 2,
                "title": "第2周：算法与数据结构",
                "items": [
                    {"title": "Intro Slides (With Answers).pdf", "href": shared_href, "activity_type": "resource"},
                    {
                        "title": "Intro Slides (No Answers).pdf",
                        "href": "https://moodle.nottingham.ac.uk/mod/resource/view.php?id=778",
                        "activity_type": "resource",
                    },
                ],
            },
        ]
        manifest = triage_module_sections(sections)
        sec1_slug = manifest["sections"][0]["slug"]
        sec2_slug = manifest["sections"][1]["slug"]
        for ch in '<>:"/\\|?*':
            self.assertNotIn(ch, sec1_slug)
        self.assertIn("算法与数据结构", sec2_slug)
        self.assertEqual(manifest["sections"][0]["items"][0]["status"], "selected")
        self.assertEqual(manifest["sections"][1]["items"][0]["status"], "skipped_format_duplicate")
        self.assertEqual(manifest["sections"][1]["items"][0]["superseded_by"], "sec01-item01")
        self.assertEqual(manifest["sections"][1]["items"][1]["status"], "skipped_no_answers_superseded")
        self.assertEqual(manifest["sections"][1]["items"][1]["superseded_by"], "sec01-item01")


if __name__ == "__main__":
    unittest.main()
