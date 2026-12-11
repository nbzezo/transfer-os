"""Test hành vi bộ lọc DPAPI của script nhập: python -m unittest rules/tools/test_import_win11migrator.py"""
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import import_win11migrator  # noqa: E402
from import_win11migrator import dpapi_dir, dpapi_file  # noqa: E402


class DpapiFilter(unittest.TestCase):
    def test_dirs_and_below_are_dropped(self):
        for p in [
            "%LOCALAPPDATA%\\Microsoft\\Credentials\\",
            "%LOCALAPPDATA%\\Microsoft\\Credentials",
            "%LOCALAPPDATA%\\microsoft\\CREDENTIALS\\blob",
            "%APPDATA%\\Microsoft\\Protect\\",
            "%APPDATA%/Microsoft/Protect/S-1-5-21-1",
            "%LOCALAPPDATA%\\Microsoft\\Vault\\",
        ]:
            self.assertTrue(dpapi_dir(p), p)

    def test_similar_names_are_kept(self):
        for p in [
            "%LOCALAPPDATA%\\Microsoft\\CredentialsBackup\\",
            "%APPDATA%\\Microsoft\\Protection\\",
            "%APPDATA%\\Microsoft\\Signatures\\",
            "%USERPROFILE%\\Credentials\\",
        ]:
            self.assertFalse(dpapi_dir(p), p)

    def test_browser_files_case_insensitive(self):
        self.assertTrue(dpapi_file("%LOCALAPPDATA%\\X\\User Data\\Default\\login data"))
        self.assertTrue(dpapi_file("%LOCALAPPDATA%\\X\\User Data\\Local State"))
        self.assertTrue(dpapi_file("%LOCALAPPDATA%/X/User Data/Default/Cookies"))
        self.assertFalse(dpapi_file("%LOCALAPPDATA%\\X\\User Data\\Default\\Bookmarks"))


class ImportRun(unittest.TestCase):
    """Chạy main() trên danh mục giả, ghi vào thư mục tạm (không đụng rules/ của repo)."""

    def test_filter_is_applied(self):
        catalog = [
            {"Name": "Windows Credential Manager", "Category": "System", "DisplayMatch": ["__always__"],
             "Files": ["%LOCALAPPDATA%\\Microsoft\\Credentials\\"]},
            {"Name": "Mixed App", "Category": "Other", "DisplayMatch": ["*Mixed App*"],
             "Files": ["%APPDATA%\\Microsoft\\Protect\\", "%APPDATA%\\MixedApp\\"]},
            {"Name": "Some Browser", "Category": "Browser", "DisplayMatch": ["*Some Browser*"],
             "Files": ["%LOCALAPPDATA%\\SB\\User Data\\Default\\Login Data",
                       "%LOCALAPPDATA%\\SB\\User Data\\Default\\Bookmarks"]},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            src, out = Path(tmp) / "src", Path(tmp) / "rules"
            src.mkdir()
            out.mkdir()
            (src / "AppProfileCatalog.json").write_text(json.dumps(catalog), encoding="utf-8")
            (src / "WingetIdMap.json").write_text("{}", encoding="utf-8")
            (src / "ExcludedApps.json").write_text("[]", encoding="utf-8")
            saved = import_win11migrator.RULES
            import_win11migrator.RULES = out
            try:
                import_win11migrator.main(src, "test")
            finally:
                import_win11migrator.RULES = saved
            names = sorted(p.name for p in (out / "apps").glob("*.json"))
            self.assertEqual(names, ["mixed-app.json", "some-browser.json"])
            mixed = json.loads((out / "apps" / "mixed-app.json").read_text(encoding="utf-8"))
            self.assertEqual(mixed["files"], ["%APPDATA%\\MixedApp\\"])
            self.assertIn(import_win11migrator.DPAPI_DIRS_NOTE, mixed["notes"])
            browser = json.loads((out / "apps" / "some-browser.json").read_text(encoding="utf-8"))
            self.assertEqual(browser["files"], ["%LOCALAPPDATA%\\SB\\User Data\\Default\\Bookmarks"])

    def test_retired_entries_are_not_regenerated(self):
        catalog = [
            {"Name": "qBittorrent Settings", "Category": "Utilities", "DisplayMatch": ["*qBittorrent*"],
             "Files": ["%APPDATA%\\qBittorrent\\qBittorrent.ini"]},
            {"Name": "Windows Task Scheduler Custom Tasks", "Category": "System", "DisplayMatch": ["__always__"],
             "Registry": ["HKCU:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\TaskManager"]},
            {"Name": "Other App", "Category": "Other", "DisplayMatch": ["*Other App*"],
             "Files": ["%APPDATA%\\OtherApp\\"]},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            src, out = Path(tmp) / "src", Path(tmp) / "rules"
            src.mkdir()
            out.mkdir()
            (src / "AppProfileCatalog.json").write_text(json.dumps(catalog), encoding="utf-8")
            (src / "WingetIdMap.json").write_text("{}", encoding="utf-8")
            (src / "ExcludedApps.json").write_text("[]", encoding="utf-8")
            saved = import_win11migrator.RULES
            import_win11migrator.RULES = out
            try:
                import_win11migrator.main(src, "test")
            finally:
                import_win11migrator.RULES = saved
            names = sorted(p.name for p in (out / "apps").glob("*.json"))
            self.assertEqual(names, ["other-app.json"])

    def test_retired_slugs_have_no_rule_file(self):
        apps = import_win11migrator.RULES / "apps"
        for s in import_win11migrator.RETIRED:
            self.assertFalse((apps / f"{s}.json").exists(), s)


if __name__ == "__main__":
    unittest.main()
