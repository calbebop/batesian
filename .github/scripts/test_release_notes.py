"""Tests for release note extraction."""

import unittest
from pathlib import Path

from release_notes import extract_notes


class ReleaseNotesTests(unittest.TestCase):
    def test_v182_section_covers_current_catalog(self):
        changelog = Path(__file__).resolve().parents[2] / "CHANGELOG.md"
        notes = extract_notes(changelog.read_text(encoding="utf-8"), "v1.8.2")
        self.assertIn("63 rules", notes)
        self.assertIn("22 A2A and 41 MCP", notes)
        self.assertIn("v1.8.1...v1.8.2", notes)
        self.assertNotIn("The v1.8.0 tag", notes)

    def test_v181_section_covers_v18_update(self):
        changelog = Path(__file__).resolve().parents[2] / "CHANGELOG.md"
        notes = extract_notes(changelog.read_text(encoding="utf-8"), "v1.8.1")
        self.assertIn("48 rules", notes)
        self.assertIn("v1.7.0...v1.8.1", notes)
        self.assertNotIn("v1.8.0 (unpublished)", notes)

    def test_extracts_only_requested_release(self):
        source = "# Changelog\n\n## v1.8.0\n\n### Fixes\n\n- Safer findings.\n\n## v1.7.0\n\n- Earlier.\n"
        self.assertEqual(extract_notes(source, "v1.8.0"), "### Fixes\n\n- Safer findings.\n")
        self.assertEqual(extract_notes(source, "v1.8.0-rc.1"), "### Fixes\n\n- Safer findings.\n")

    def test_rejects_missing_or_empty_section(self):
        for source in ("## v1.7.0\n- Earlier.\n", "## v1.8.0\n\n## v1.7.0\n- Earlier.\n"):
            with self.assertRaises(ValueError):
                extract_notes(source, "v1.8.0")

    def test_rejects_invalid_tag(self):
        with self.assertRaises(ValueError):
            extract_notes("## v1.8.0\n- Fix.\n", "main")


if __name__ == "__main__":
    unittest.main()
