"""Public browser assets shared with the Worker build. No operator data."""
from http.server import SimpleHTTPRequestHandler
import json
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent
PUBLIC = frozenset(json.loads((ROOT / "public-assets.json").read_text(encoding="utf8")))
EXTRAS = frozenset({".well-known/hyperpass-manifest.json", "hyperpass-recovery.download"})


def public_asset(root, url):
    """Resolve only named assets. Never fall back to listing a directory."""
    path = urlsplit(url).path
    name = path[1:] if path.startswith("/") else path
    if not name:
        name = "index.html"
    elif name + ".html" in PUBLIC:
        name += ".html"
    if name not in PUBLIC and name not in EXTRAS:
        return None
    root = Path(root).resolve()
    candidate = root / name
    if candidate.resolve() != candidate or not candidate.is_file():
        return None
    return str(candidate)


class PublicFiles(SimpleHTTPRequestHandler):
    def send_head(self):
        # SimpleHTTPRequestHandler uses this for both GET and HEAD.
        self._asset = public_asset(self.directory, self.path)
        if self._asset is None:
            self.send_error(404, "Not found")
            return None
        return super().send_head()

    def translate_path(self, path):
        return self._asset

    def list_directory(self, path):
        self.send_error(404, "Not found")
        return None

    def end_headers(self):
        if getattr(self, "_asset", None) and self._asset.endswith(".download"):
            self.send_header("Content-Disposition", 'attachment; filename="hyperpass-recovery.html"')
        super().end_headers()
