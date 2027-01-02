#!/usr/bin/env python3
"""Unit tests for collect_ux_scene browser discovery and Chromium fallback."""

from __future__ import annotations

from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import collect_ux_scene as collector  # noqa: E402


class TestFindSystemChromium(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.addCleanup(self.tmp.cleanup)

    def _make_fake_bin(self, name: str) -> Path:
        target = self.root / name
        target.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        return target

    def test_explicit_file_and_symlink_resolution(self) -> None:
        real_bin = self._make_fake_bin("chrome-real")
        link_bin = self.root / "google-chrome"
        link_bin.symlink_to(real_bin)
        self.assertEqual(collector.find_system_chromium(str(link_bin)), str(link_bin))
        with self.assertRaises(FileNotFoundError) as ctx:
            collector.find_system_chromium(str(self.root / "missing-chrome"))
        self.assertIn("browser executable not found", str(ctx.exception))

    def test_env_var_precedence_and_invalid_env_skip(self) -> None:
        nfrd_bin = self._make_fake_bin("nfrd-chromium")
        pw_bin = self._make_fake_bin("pw-chromium")
        env = {
            "NFRD_CHROMIUM_PATH": str(nfrd_bin),
            "PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH": str(pw_bin),
        }
        with patch.dict("os.environ", env, clear=True):
            self.assertEqual(collector.find_system_chromium(None), str(nfrd_bin))
        env_fallback = {
            "NFRD_CHROMIUM_PATH": str(self.root / "nonexistent"),
            "PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH": str(pw_bin),
        }
        with patch.dict("os.environ", env_fallback, clear=True):
            self.assertEqual(collector.find_system_chromium(None), str(pw_bin))

    def test_which_and_standard_os_paths(self) -> None:
        which_bin = self._make_fake_bin("chromium-browser")
        with patch.dict("os.environ", {}, clear=True):
            with patch("shutil.which", side_effect=lambda c: str(which_bin) if c == "chromium-browser" else None):
                self.assertEqual(collector.find_system_chromium(None), str(which_bin))
        prog_files = self.root / "ProgramFiles"
        win_chrome = prog_files / "Google" / "Chrome" / "Application" / "chrome.exe"
        win_chrome.parent.mkdir(parents=True, exist_ok=True)
        win_chrome.write_text("stub", encoding="utf-8")
        with patch.dict("os.environ", {"PROGRAMFILES": str(prog_files)}, clear=True):
            with patch("shutil.which", return_value=None):
                with patch.object(collector, "MACOS_BROWSER_PATHS", ()):
                    self.assertEqual(collector.find_system_chromium(None), str(win_chrome))

    def test_returns_none_when_no_browser_exists(self) -> None:
        with patch.dict("os.environ", {}, clear=True):
            with patch("shutil.which", return_value=None):
                with patch.object(collector, "MACOS_BROWSER_PATHS", ()):
                    self.assertIsNone(collector.find_system_chromium(None))


class TestLaunchChromium(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.addCleanup(self.tmp.cleanup)
        self.sys_bin = self.root / "system-chromium"
        self.sys_bin.write_text("#!/bin/sh\n", encoding="utf-8")

    def test_explicit_and_env_launch_bypass_managed_cache(self) -> None:
        calls: list[dict[str, object]] = []
        pw = SimpleNamespace(chromium=SimpleNamespace(launch=lambda **kw: (calls.append(kw), "ok")[1]))
        with patch.dict("os.environ", {}, clear=True):
            res = collector.launch_chromium(pw, str(self.sys_bin))
        self.assertEqual(res, "ok")
        self.assertEqual(calls, [{"headless": True, "executable_path": str(self.sys_bin)}])
        calls.clear()
        with patch.dict("os.environ", {"NFRD_CHROMIUM_PATH": str(self.sys_bin)}, clear=True):
            res2 = collector.launch_chromium(pw, None)
        self.assertEqual(res2, "ok")
        self.assertEqual(calls, [{"headless": True, "executable_path": str(self.sys_bin)}])

    def test_fallback_on_missing_playwright_executable(self) -> None:
        calls: list[dict[str, object]] = []

        def fake_launch(**kw: object) -> str:
            calls.append(kw)
            if "executable_path" not in kw:
                raise RuntimeError("BrowserType.launch: Executable doesn't exist at /ms-playwright/chromium")
            return "fallback-browser"

        pw = SimpleNamespace(chromium=SimpleNamespace(launch=fake_launch))
        with patch.dict("os.environ", {}, clear=True):
            with patch.object(collector, "find_system_chromium", return_value=str(self.sys_bin)):
                browser = collector.launch_chromium(pw, None)
        self.assertEqual(browser, "fallback-browser")
        self.assertEqual(
            calls,
            [{"headless": True}, {"headless": True, "executable_path": str(self.sys_bin)}],
        )

    def test_reraises_when_no_fallback_or_unrelated_error(self) -> None:
        pw_missing = SimpleNamespace(
            chromium=SimpleNamespace(launch=Mock(side_effect=RuntimeError("Please run the following command: playwright install")))
        )
        with patch.dict("os.environ", {}, clear=True):
            with patch.object(collector, "find_system_chromium", return_value=None):
                with self.assertRaisesRegex(RuntimeError, "Please run the following command"):
                    collector.launch_chromium(pw_missing, None)

        pw_timeout = SimpleNamespace(
            chromium=SimpleNamespace(launch=Mock(side_effect=RuntimeError("Target closed unexpectedly")))
        )
        with patch.dict("os.environ", {}, clear=True):
            with patch.object(collector, "find_system_chromium", return_value=str(self.sys_bin)):
                with self.assertRaisesRegex(RuntimeError, "Target closed unexpectedly"):
                    collector.launch_chromium(pw_timeout, None)

    def test_cli_parser_accepts_browser_executable(self) -> None:
        args = collector.build_parser().parse_args([
            "--url", "https://example.com",
            "--out-scene", "/tmp/out.json",
            "--browser-executable", str(self.sys_bin),
        ])
        self.assertEqual(args.browser_executable, str(self.sys_bin))


class TestCaptureMetadata(unittest.TestCase):
    def test_compact_node_preserves_bg_kind_and_animated(self) -> None:
        raw = {
            "id": "card-1",
            "role": "text",
            "rect": {"x": 10, "y": 20, "w": 200, "h": 40},
            "fg": "rgba(0,0,0,0.8)",
            "bg": "rgba(255,255,255,0.5)",
            "bg_kind": "translucent",
            "animated": True,
        }
        node = collector.compact_node(raw)
        self.assertEqual(node["bg_kind"], "translucent")
        self.assertTrue(node["animated"])

        grad = collector.compact_node({
            "id": "hero",
            "role": "heading",
            "rect": {"x": 0, "y": 0, "w": 320, "h": 80},
            "bg_kind": "gradient",
        })
        self.assertEqual(grad["bg_kind"], "gradient")
        self.assertNotIn("animated", grad)

    def test_capture_js_handles_bg_kind_and_eff_opacity(self) -> None:
        js = collector.CAPTURE_DOM_JS
        self.assertIn("resolveBgInfo", js)
        self.assertIn("gradient", js)
        self.assertIn("media", js)
        self.assertIn("translucent", js)
        self.assertIn("effOpacity", js)
        self.assertIn("getImageData", js)
        self.assertIn("isAnim", js)
        self.assertIn("c.el.parentElement", js)

    def test_capture_viewport_emits_pixel_capture_meta(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            shot = Path(td) / "capture_desktop.png"
            fake_page = Mock()
            fake_page.evaluate.return_value = {"nodes": [], "eligible_nodes": 0}
            fake_ctx = Mock()
            fake_ctx.new_page.return_value = fake_page
            fake_browser = Mock()
            fake_browser.new_context.return_value = fake_ctx
            cfg = collector.CollectorConfig(
                "https://example.com",
                Path(td) / "scene.json",
                Path(td),
                "capture",
                "editorial-longform",
                "viewport",
                False,
                [("desktop", 1440, 900)],
                None,
            )
            vp = collector.capture_viewport(fake_browser, cfg, ("desktop", 1440, 900), shot)
            self.assertEqual(
                vp["pixel_capture"],
                {"width": 1440, "height": 900, "dpr": 1.0, "full_page": False},
            )
            vp_no_shot = collector.capture_viewport(fake_browser, cfg, ("desktop", 1440, 900), None)
            self.assertNotIn("pixel_capture", vp_no_shot)

    def test_capture_js_nontext_svg_and_border_not_gated_by_own_bg(self) -> None:
        js = collector.CAPTURE_DOM_JS
        svg_pos = js.find("const svg = ")
        own_bg_pos = js.find("else if (ownBg && ownBg.a > 0.05")
        border_pos = js.find("c.cs.borderTopWidth")
        self.assertGreater(svg_pos, 0)
        self.assertGreater(own_bg_pos, svg_pos)
        self.assertGreater(border_pos, own_bg_pos)
        self.assertIn("path,circle,rect,line,polyline,polygon,g", js)
        self.assertIn("borderTopColor", js)
        self.assertIn("s === 'none'", js)

    def test_capture_js_inline_prose_excludes_nav_and_bare_li(self) -> None:
        js = collector.CAPTURE_DOM_JS
        self.assertIn("!el.closest('nav,[role=\"navigation\"]')", js)
        self.assertIn("el.closest('p,blockquote,dd,figcaption')", js)
        self.assertNotIn("p,blockquote,dd,figcaption,li", js)


class TestTransparentNonTextPlaywright(unittest.TestCase):
    def test_transparent_svg_and_bordered_buttons_emit_fg_and_bg(self) -> None:
        if collector.sync_playwright is None:
            self.skipTest("playwright is not installed")
        import json

        html = (
            "<!doctype html><html><body style='margin:0;background:#ffffff;color:#111827'>"
            "<button aria-label='Toggle theme' style='background:transparent;border:0;color:#111827;width:44px;height:44px'>"
            "<svg width='20' height='20' fill='none' stroke='currentColor' stroke-width='2'>"
            "<path d='M2 2 L14 14'/></svg></button>"
            "<button aria-label='Child stroke' style='background:transparent;border:0;width:44px;height:44px'>"
            "<svg width='20' height='20' fill='none'>"
            "<path stroke='#0f172a' stroke-width='2' d='M2 2 L14 14'/></svg></button>"
            "<button aria-label='Menu' style='background:transparent;border:2px solid #111827;width:44px;height:44px'></button>"
            "</body></html>"
        )
        with tempfile.TemporaryDirectory() as td:
            html_path = Path(td) / "controls.html"
            out_scene = Path(td) / "scene.json"
            html_path.write_text(html, encoding="utf-8")
            cfg = collector.CollectorConfig(
                html_path.resolve().as_uri(),
                out_scene,
                None,
                "capture",
                "editorial-longform",
                "viewport",
                False,
                [("desktop", 1440, 900)],
                None,
            )
            bundle = json.loads(collector.collect_bundle(cfg).decode("utf-8"))
        nodes = {n["id"]: n for n in bundle["viewports"][0]["nodes"]}
        for node_id, expected_fg in (
            ("button-toggle-theme", "#111827"),
            ("button-child-stroke", "#0f172a"),
            ("button-menu", "#111827"),
        ):
            self.assertIn(node_id, nodes, f"missing {node_id} in {list(nodes)}")
            node = nodes[node_id]
            self.assertTrue(node.get("non_text"))
            self.assertEqual(node.get("fg"), expected_fg)
            self.assertEqual(node.get("bg"), "#ffffff")

    def test_inline_prose_excludes_nav_link_and_marks_paragraph_link(self) -> None:
        if collector.sync_playwright is None:
            self.skipTest("playwright is not installed")
        import json

        html = (
            "<!doctype html><html><body style='margin:0;background:#ffffff;color:#111827'>"
            "<nav aria-label='Main'><ul style='margin:0;padding:0;list-style:none'>"
            "<li><a id='nav-tiny' href='#a' style='display:inline;font-size:8px;line-height:1'>X</a></li>"
            "</ul></nav>"
            "<p id='prose-p' style='font-size:16px'>Read the "
            "<a id='prose-link' href='#docs' style='display:inline'>docs</a> carefully.</p>"
            "</body></html>"
        )
        with tempfile.TemporaryDirectory() as td:
            html_path = Path(td) / "inline_prose.html"
            out_scene = Path(td) / "scene.json"
            html_path.write_text(html, encoding="utf-8")
            cfg = collector.CollectorConfig(
                html_path.resolve().as_uri(),
                out_scene,
                None,
                "capture",
                "editorial-longform",
                "viewport",
                False,
                [("phone", 390, 844)],
                None,
            )
            bundle = json.loads(collector.collect_bundle(cfg).decode("utf-8"))
        nodes = {n["id"]: n for n in bundle["viewports"][0]["nodes"]}
        nav_link = nodes["nav-tiny"]
        self.assertFalse(nav_link.get("inline_prose", False))
        self.assertNotIn("inline_prose", nav_link)
        ancestors: list[str] = []
        pid = nav_link.get("parent_id")
        while pid is not None and len(ancestors) < 16:
            anc = nodes[pid]
            ancestors.append(anc["role"])
            pid = anc.get("parent_id")
        self.assertIn("nav", ancestors)
        prose_link = nodes["prose-link"]
        self.assertTrue(prose_link.get("inline_prose"))
        self.assertEqual(prose_link.get("parent_id"), "prose-p")
        self.assertEqual(nodes["prose-p"]["role"], "text")


if __name__ == "__main__":
    unittest.main()
