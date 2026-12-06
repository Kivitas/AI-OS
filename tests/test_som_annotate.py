from __future__ import annotations

import asyncio
from pathlib import Path
import tempfile
from typing import Any
import unittest

from aios.browser.manager import BrowserManager, _SOM_INJECT_JS, _SOM_REMOVE_JS
from aios.core.config import AIOSConfig
from tests.fixtures.demo_app import DemoAppServer


NON_INTERACTIVE_LANDMARK_ROLES = frozenset(
    {"banner", "main", "form", "heading", "navigation", "region", "complementary", "contentinfo"}
)


def _rect_overlap_area(a: dict[str, Any], b: dict[str, Any]) -> float:
    ox = max(0.0, min(a["x"] + a["width"], b["x"] + b["width"]) - max(a["x"], b["x"]))
    oy = max(0.0, min(a["y"] + a["height"], b["y"] + b["height"]) - max(a["y"], b["y"]))
    return ox * oy


class TestSetOfMarkAnnotate(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.aios_home = Path(self.temp_dir.name) / "aios_home"
        self.aios_home.mkdir(parents=True, exist_ok=True)
        self.out_dir = Path(self.temp_dir.name) / "out"
        self.out_dir.mkdir(parents=True, exist_ok=True)

        self.config = AIOSConfig(home=self.aios_home)
        self.bm = BrowserManager(self.config)

        self.demo = DemoAppServer(host="127.0.0.1", port=0)
        self.base_url = self.demo.start()

    async def asyncTearDown(self) -> None:
        try:
            await self.bm.close()
        finally:
            self.demo.stop()
            self.temp_dir.cleanup()

    async def test_status_snapshot_idle_does_not_launch_chromium(self) -> None:
        snap = self.bm.status_snapshot()
        self.assertFalse(snap["running"])
        self.assertEqual(snap["sessions_count"], 0)
        self.assertEqual(snap["sessions"], [])
        self.assertIsNone(self.bm._browser)
        self.assertIsNone(self.bm._playwright)

    async def test_demo_app_som_interactive_only_zero_overlaps_and_cleanup(self) -> None:
        routes = ["/", "/login", "/dashboard"]

        for idx, route in enumerate(routes):
            url = f"{self.base_url}{route}"
            await self.bm.open(url)

            # Full-tree a11y snapshot (includes both interactive and non-interactive nodes)
            snap = await self.bm.a11y(interactive_only=False)
            self.assertGreater(len(snap.refs), 0, f"Expected refs on {route}")

            interactive_refs = {
                ref: info for ref, info in snap.refs.items() if info.interactive
            }
            non_interactive_refs = {
                ref: info for ref, info in snap.refs.items() if not info.interactive
            }
            self.assertGreater(len(interactive_refs), 0, f"Expected interactive refs on {route}")
            self.assertGreater(
                len(non_interactive_refs),
                0,
                f"Expected non-interactive refs on {route} in full-tree snapshot",
            )

            # Annotated screenshot (interactive-only default)
            shot_path = self.out_dir / f"som_{idx}.png"
            shot_res = await self.bm.screenshot(path=shot_path, annotate=True)
            self.assertTrue(shot_res["ok"])
            self.assertTrue(shot_path.is_file())
            png_bytes = shot_path.read_bytes()
            self.assertTrue(png_bytes.startswith(b"\x89PNG\r\n\x1a\n"))
            self.assertGreater(shot_res["annotated_refs"], 0)
            self.assertLessEqual(shot_res["annotated_refs"], len(interactive_refs))
            self.assertLess(shot_res["annotated_refs"], len(snap.refs))

            # Overlay MUST be removed from DOM after screenshot capture
            overlay_after = await self.bm.eval_js(
                "document.querySelectorAll('#__aios_som_overlay__').length"
            )
            self.assertEqual(overlay_after["result"], 0)

            # Directly verify collision-free badge geometry & exact @eN ref preservation
            session, tab = await self.bm._resolve_session_and_tab("default", None)
            som_items = [
                {
                    "ref": entry.ref,
                    "local_key": (
                        entry.local_key
                        if entry.frame == tab.page.main_frame
                        else None
                    ),
                    "role": entry.role,
                    "x": entry.bbox.x if entry.bbox else 0.0,
                    "y": entry.bbox.y if entry.bbox else 0.0,
                    "width": entry.bbox.width if entry.bbox else 0.0,
                    "height": entry.bbox.height if entry.bbox else 0.0,
                }
                for entry in tab.refs.entries().values()
                if entry.interactive
            ]

            try:
                som_res = await tab.page.evaluate(
                    _SOM_INJECT_JS,
                    {"items": som_items, "fullPage": False},
                )
                badges = som_res["badges"]
                self.assertEqual(som_res["count"], len(badges))
                self.assertGreater(len(badges), 0)

                dom_badge_count = await tab.page.evaluate(
                    "document.querySelectorAll('#__aios_som_overlay__ [data-som-badge=\"1\"]').length"
                )
                self.assertEqual(dom_badge_count, len(badges))

                # Every placed badge must correspond to an interactive ref (no banner/main/form/heading)
                for b in badges:
                    ref = b["ref"]
                    self.assertIn(ref, interactive_refs)
                    self.assertTrue(snap.refs[ref].interactive)
                    self.assertNotIn(b["role"].lower(), NON_INTERACTIVE_LANDMARK_ROLES)

                # Zero pairwise overlap between any two badge rectangles
                for i in range(len(badges)):
                    for j in range(i + 1, len(badges)):
                        area = _rect_overlap_area(badges[i], badges[j])
                        self.assertEqual(
                            area,
                            0.0,
                            f"Overlap ({area}) on {route} between {badges[i]} and {badges[j]}",
                        )
            finally:
                await tab.page.evaluate(_SOM_REMOVE_JS)

            overlay_cleaned = await self.bm.eval_js(
                "document.querySelectorAll('#__aios_som_overlay__').length"
            )
            self.assertEqual(overlay_cleaned["result"], 0)

            # annotate_all=True includes non-interactive elements too
            shot_all_path = self.out_dir / f"som_all_{idx}.png"
            shot_all_res = await self.bm.screenshot(
                path=shot_all_path,
                annotate=True,
                annotate_all=True,
            )
            self.assertGreater(shot_all_res["annotated_refs"], shot_res["annotated_refs"])
            overlay_after_all = await self.bm.eval_js(
                "document.querySelectorAll('#__aios_som_overlay__').length"
            )
            self.assertEqual(overlay_after_all["result"], 0)

    async def test_capture_frame_and_status_snapshot_active(self) -> None:
        await self.bm.open(f"{self.base_url}/")

        # capture_frame with annotate=True auto-runs a11y if refs empty and returns valid PNG
        png_bytes, meta = await self.bm.capture_frame(annotate=True)
        self.assertIsInstance(png_bytes, bytes)
        self.assertTrue(png_bytes.startswith(b"\x89PNG\r\n\x1a\n"))
        self.assertGreater(len(png_bytes), 500)
        self.assertEqual(meta["session_id"], "default")
        self.assertTrue(meta["tab_id"].startswith("tab_"))
        self.assertTrue(meta["url"].endswith("/"))
        self.assertGreater(meta["annotated_refs"], 0)

        # Ensure overlay cleaned up after capture_frame
        overlay_after = await self.bm.eval_js(
            "document.querySelectorAll('#__aios_som_overlay__').length"
        )
        self.assertEqual(overlay_after["result"], 0)

        # status_snapshot reflects active browser without blocking
        status = self.bm.status_snapshot()
        self.assertTrue(status["running"])
        self.assertEqual(status["sessions_count"], 1)
        self.assertEqual(status["sessions"][0]["session_id"], "default")
        self.assertEqual(len(status["sessions"][0]["tabs"]), 1)
        tab_snap = status["sessions"][0]["tabs"][0]
        self.assertTrue(tab_snap["url"].endswith("/"))
        self.assertEqual(tab_snap["title"], "AIOS Demo Home")

    async def test_dense_toolbar_zero_badge_overlaps(self) -> None:
        html = (
            "<!DOCTYPE html><html><body style='margin:24px;'>"
            "<div style='display:flex;gap:2px;'>"
            + "".join(
                f"<button style='width:24px;height:22px;padding:0;font-size:10px;'>B{i}</button>"
                for i in range(1, 13)
            )
            + "</div></body></html>"
        )
        await self.bm.open(f"data:text/html,{html}")
        await self.bm.a11y(interactive_only=True)
        session, tab = await self.bm._resolve_session_and_tab("default", None)
        som_items = [
            {
                "ref": entry.ref,
                "local_key": entry.local_key,
                "role": entry.role,
                "x": entry.bbox.x if entry.bbox else 0.0,
                "y": entry.bbox.y if entry.bbox else 0.0,
                "width": entry.bbox.width if entry.bbox else 0.0,
                "height": entry.bbox.height if entry.bbox else 0.0,
            }
            for entry in tab.refs.entries().values()
            if entry.interactive
        ]
        self.assertEqual(len(som_items), 12)
        try:
            som_res = await tab.page.evaluate(
                _SOM_INJECT_JS,
                {"items": som_items, "fullPage": False},
            )
            badges = som_res["badges"]
            self.assertEqual(len(badges), 12)
            for i in range(len(badges)):
                for j in range(i + 1, len(badges)):
                    area = _rect_overlap_area(badges[i], badges[j])
                    self.assertEqual(
                        area,
                        0.0,
                        f"Dense toolbar overlap ({area}) between {badges[i]} and {badges[j]}",
                    )
        finally:
            await tab.page.evaluate(_SOM_REMOVE_JS)


if __name__ == "__main__":
    unittest.main()
