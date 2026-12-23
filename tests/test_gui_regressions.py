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

    # ── 文字の種類とサイズ ───────────────────────────────────

    MAIL = "From: a@example.com\nContent-Type: text/plain; charset=utf-8\n\nhello\n"

    @staticmethod
    def _rendered_sizes(browser) -> set[int]:
        sizes = set()
        block = browser.document().begin()
        while block.isValid():
            it = block.begin()
            while not it.atEnd():
                sizes.add(it.fragment().charFormat().font().pixelSize())
                it += 1
            block = block.next()
        return sizes

    def test_input_uses_system_fixed_font(self):
        from PySide6.QtGui import QFontDatabase

        self.window._input_edit.ensurePolished()
        expected = QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont).family()
        self.assertEqual(self.window._input_edit.font().family(), expected)

    def test_zoom_changes_input_and_results_and_survives_theme_change(self):
        window = self.window
        dark_mode = window._dark_mode
        window._input_edit.setPlainText(self.MAIL)
        window._convert()
        window._input_edit.ensurePolished()
        input_size = window._input_edit.font().pixelSize()
        report_sizes = self._rendered_sizes(window._report_browser)

        for _ in range(3):
            window._zoom(1)
        try:
            for _ in range(2):
                self.assertEqual(window._input_edit.font().pixelSize(), input_size + 3)
                # 見出しは Qt が基準サイズとの比率で拡大するため、3px 以上大きくなる
                zoomed = self._rendered_sizes(window._report_browser)
                self.assertEqual(len(zoomed), len(report_sizes))
                for before, after in zip(sorted(report_sizes), sorted(zoomed)):
                    self.assertGreaterEqual(after, before + 3)
                window._toggle_theme()
        finally:
            window._dark_action.setChecked(dark_mode)

        for _ in range(3):
            window._zoom(-1)
        self.assertEqual(window._input_edit.font().pixelSize(), input_size)
        self.assertEqual(self._rendered_sizes(window._report_browser), report_sizes)

    def test_zoom_does_not_rewrite_mail_text(self):
        text = '<p style="font-size: 12px">'
        self.window._input_edit.setPlainText(self.MAIL.replace("hello", text))
        self.window._convert()
        self.window._zoom(1)

        self.assertIn(text, self.window._decoded_browser.toPlainText())

    def test_zoom_is_limited(self):
        from src.gui.main_window import BASE_FONT_PX, MAX_FONT_DELTA, MIN_FONT_DELTA

        for direction, limit in ((1, MAX_FONT_DELTA), (-1, MIN_FONT_DELTA)):
            for _ in range(40):
                self.window._zoom(direction)
            self.window._input_edit.ensurePolished()
            self.assertEqual(self.window._input_edit.font().pixelSize(), BASE_FONT_PX + limit)


if __name__ == "__main__":
    unittest.main()
