"""Test hành vi bộ lọc DPAPI của script nhập: python -m unittest rules/tools/test_import_win11migrator.py"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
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
        self.assertFalse(dpapi_file("%LOCALAPPDATA%\\X\\User Data\\Default\\Bookmarks"))


if __name__ == "__main__":
    unittest.main()
