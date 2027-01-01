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


if __name__ == "__main__":
    unittest.main()
