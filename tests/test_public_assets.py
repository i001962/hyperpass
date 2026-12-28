import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from static_assets import PUBLIC, public_asset


class PublicAssetTests(unittest.TestCase):
    def test_named_pages_and_sdk(self):
        with TemporaryDirectory() as temp:
            for name in ("index.html", "confirm-export.html", "auth.html", "account-backup.js"):
                (Path(temp) / name).write_text("test")
            for url, name in (("/", "index.html"), ("/auth?v=1", "auth.html"),
                              ("/confirm-export", "confirm-export.html"),
                              ("/account-backup.js", "account-backup.js")):
                self.assertEqual(public_asset(temp, url), str(Path(temp).resolve() / name))

    def test_unknown_files_and_symlinks_are_private(self):
        with TemporaryDirectory() as temp:
            private = Path(temp) / "unpublished.json"
            private.write_text("test")
            (Path(temp) / "auth.html").symlink_to(private)
            for url in ("/unpublished.json", "/auth", "/auth.html", "/unknown/"):
                self.assertIsNone(public_asset(temp, url))

    def test_only_shipped_web_assets(self):
        self.assertIn("hyperpass.js", PUBLIC)
        self.assertIn("confirm-export.html", PUBLIC)
        for name in PUBLIC:
            self.assertEqual(name, Path(name).name)
            self.assertIn(Path(name).suffix, {".html", ".js", ".svg", ".jpg", ".ico", ".png"})


if __name__ == "__main__":
    unittest.main()
