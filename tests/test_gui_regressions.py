import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

# CI では ABYSSPEEK_REQUIRE_GUI_TESTS=1 を設定し、GUI テストが黙ってスキップされないようにする
REQUIRE_GUI_TESTS = os.environ.get("ABYSSPEEK_REQUIRE_GUI_TESTS") == "1"

try:
    from PySide6.QtWidgets import QApplication

    from src.gui.main_window import MainWindow
except ImportError as exc:
    if REQUIRE_GUI_TESTS:
        raise
    QApplication = None
    MainWindow = None
    GUI_IMPORT_ERROR = f"GUI tests skipped: {exc}"
else:
    GUI_IMPORT_ERROR = ""


@unittest.skipIf(QApplication is None, GUI_IMPORT_ERROR)
class GuiRegressionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.window = MainWindow()

    def tearDown(self):
        self.window.close()
        self.app.processEvents()

    def test_sample_read_error_is_reported_without_escaping(self):
        with tempfile.TemporaryDirectory() as directory:
            sample_path = Path(directory) / "sample_header.txt"
            sample_path.write_text("sample", encoding="utf-8")
            with (
                patch("src.gui.main_window.SAMPLE_PATH", sample_path),
                patch("src.gui.main_window.read_text", side_effect=OSError("unreadable")),
                patch("src.gui.main_window.QMessageBox.critical") as critical,
            ):
                self.window._load_sample()

        critical.assert_called_once()

    def test_license_dialog_shows_third_party_notices(self):
        with patch("src.gui.main_window.QDialog.exec") as exec_dialog:
            self.window._show_licenses()

        exec_dialog.assert_called_once()

    def test_relative_notice_links_open_bundled_files(self):
        from PySide6.QtCore import QUrl

        from src.gui.main_window import NOTICES_PATH

        with patch("src.gui.main_window.QDesktopServices.openUrl") as open_url:
            self.window._open_notice_link(QUrl("licenses/LGPL-3.0.txt"))

        opened = Path(open_url.call_args.args[0].toLocalFile())
        self.assertEqual(opened, NOTICES_PATH.parent / "licenses" / "LGPL-3.0.txt")
        self.assertTrue(opened.is_file())

    def test_missing_license_notices_are_reported(self):
        with (
            patch("src.gui.main_window.NOTICES_PATH", Path("missing_notices.md")),
            patch("src.gui.main_window.QMessageBox.warning") as warning,
        ):
            self.window._show_licenses()

        warning.assert_called_once()

    # ── ローカル AI ──────────────────────────────────────────

    MAIL = "From: a@example.com\nContent-Type: text/plain; charset=utf-8\n\nhello\n"

    def _explanation(self):
        from src.services.llm_explainer import LlmExplanation

        return LlmExplanation(summary="AI の説明", points=[], view="uncertain", model="test")

    def test_ai_is_not_called_when_disabled(self):
        self.window._ai_enabled = False
        self.window._input_edit.setPlainText(self.MAIL)

        with patch("src.gui.main_window.explain") as explain:
            self.window._convert()

        explain.assert_not_called()
        self.assertIsNone(self.window._ai_section)

    def test_ai_redo_does_not_connect_when_disabled(self):
        self.window._ai_action.setChecked(False)
        self.window._set_ai_enabled(False)
        self.window._input_edit.setPlainText(self.MAIL)
        self.window._convert()

        with patch("src.gui.main_window.threading.Thread") as thread:
            self.window._start_ai_explanation()

        thread.assert_not_called()
        self.assertFalse(self.window._ai_redo_action.isEnabled())

    def test_ai_explanation_is_shown_when_enabled(self):
        import time

        self.window._ai_enabled = True
        self.window._input_edit.setPlainText(self.MAIL)

        with patch("src.gui.main_window.explain", return_value=self._explanation()):
            self.window._convert()
            deadline = time.monotonic() + 5
            while self.window._ai_section.status == "pending" and time.monotonic() < deadline:
                self.app.processEvents()
                time.sleep(0.01)

        self.assertEqual(self.window._ai_section.status, "done")
        self.assertIn("AI の説明", self.window._report_browser.toPlainText())

    def test_stale_ai_result_is_ignored(self):
        self.window._ai_enabled = False
        self.window._input_edit.setPlainText(self.MAIL)
        self.window._convert()
        stale = self.window._ai_generation - 1

        self.window._on_ai_finished(stale, self._explanation(), "")

        self.assertIsNone(self.window._ai_section)

    def test_ai_settings_reject_external_endpoint(self):
        from src.gui.main_window import AiSettingsDialog

        dialog = AiSettingsDialog(self.window, "http://203.0.113.5:11434", "qwen3:4b")
        with patch("src.gui.main_window.QMessageBox.warning") as warning:
            dialog._accept_if_valid()

        warning.assert_called_once()
        self.assertNotEqual(dialog.result(), dialog.DialogCode.Accepted)


if __name__ == "__main__":
    unittest.main()
