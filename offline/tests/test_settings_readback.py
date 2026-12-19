"""Check the local readback control without opening a browser or HID device."""
from hashlib import sha256
from html.parser import HTMLParser
import importlib.util
import json
from pathlib import Path
import unittest

OFFLINE = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("build_settings", OFFLINE / "build_settings.py")
builder = importlib.util.module_from_spec(spec)
spec.loader.exec_module(builder)


class Buttons(HTMLParser):
    def __init__(self):
        super().__init__()
        self.buttons = []

    def handle_starttag(self, tag, attrs):
        if tag == "button":
            self.buttons.append(dict(attrs))


class ReadbackControlTests(unittest.TestCase):
    def setUp(self):
        self.source = (builder.SOURCE / "index.html").read_text(encoding="utf-8")

    def test_readback_button_is_visible_and_has_no_inline_action(self):
        page = builder.expose_readback_button(self.source)
        parser = Buttons()
        parser.feed(page)
        matches = [button for button in parser.buttons if button.get("id") == "sync"]
        self.assertEqual(len(matches), 1)
        self.assertNotIn("hidden", matches[0])
        self.assertNotIn("onclick", matches[0])
        self.assertEqual(matches[0]["type"], "button")
        self.assertIn(builder.READBACK_STYLE, page)
        self.assertEqual(page.count("data-local-readback"), 1)

    def test_changed_or_duplicate_upstream_control_is_rejected(self):
        for page in (self.source.replace('id="sync"', 'id="changed"'), self.source + self.source):
            with self.subTest(page_length=len(page)), self.assertRaises(SystemExit):
                builder.expose_readback_button(page)

    def test_generated_page_matches_current_builder(self):
        page = (builder.SITE / "index.html").read_text(encoding="utf-8")
        self.assertIn(builder.READBACK_STYLE, page)
        self.assertIn('type="button" id="sync"', page)
        self.assertNotIn('title="读取设备配置" hidden', page)

    def test_upstream_app_and_transport_remain_byte_identical(self):
        for name in ("app.js", "protocol.js", "view.js"):
            with self.subTest(file=name):
                self.assertEqual((builder.SOURCE / name).read_bytes(), (builder.SITE / name).read_bytes())
        app = (builder.SITE / "app.js").read_text(encoding="utf-8")
        self.assertIn('u("#sync").onclick=()=>ke(hr)', app)

    def test_generated_manifest_matches_every_file(self):
        manifest = json.loads((builder.SITE.parent / "site-manifest.json").read_text(encoding="utf-8"))
        actual = {
            str(path.relative_to(builder.SITE)).replace("\\", "/"): sha256(path.read_bytes()).hexdigest()
            for path in builder.SITE.rglob("*") if path.is_file()
        }
        self.assertEqual(manifest, actual)


if __name__ == "__main__":
    unittest.main()
