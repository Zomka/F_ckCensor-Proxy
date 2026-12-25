import asyncio
import json
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import Mock, call, patch
from urllib.error import HTTPError

import fkc_catalog as catalog
import fkc_proxy as proxy


def database(tid, template="example.org/audio/%%"):
    storage = {"trackIds": [tid], "urlTemplate": template}
    return json.dumps({"sources": [{"tracksStorages": [storage]}]}).encode()


class CatalogTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.path = root / "list_v2.json"
        ctx = Mock()
        ctx.options.confdir = str(root)
        ctx.options.listen_host = "127.0.0.1"
        paths = patch.multiple(proxy, ctx=ctx, CACHE=self.path, CACHE_DIR=root / "cache",
                               TEMPLATE_CACHE=root / "album.json", BLOCK_CACHE=root / "block.json")
        paths.start()
        self.addCleanup(paths.stop)
        self.proxy = proxy.FkcProxy()
        self.addCleanup(self.proxy.done)

    def test_bad_update_preserves_catalog_and_backup(self):
        old = database(1)
        self.path.write_bytes(old)
        with patch.object(catalog, "fetch", return_value=database(2)):
            current = catalog.update(self.path, "url", catalog.parse_list, catalog.parse_list(old))
        for bad in (b'{', b'{"sources":null}', b'{"sources":[]}', b'{"sources":[{"tracksStorages":{}}]}'):
            with self.subTest(bad=bad), patch.object(catalog, "fetch", return_value=bad):
                with self.assertRaises(ValueError):
                    catalog.update(self.path, "url", catalog.parse_list, current)
                self.assertEqual(self.path.read_bytes(), database(2))
                self.assertEqual(json.loads(self.path.with_suffix(".json.bak").read_bytes()), json.loads(old))

    def test_repair_keeps_previous_generation(self):
        backup = self.path.with_suffix(".json.bak")
        backup.write_bytes(database(1))
        self.path.write_bytes(b"")
        current = catalog.parse_list(database(2))
        with patch.object(catalog, "fetch", return_value=database(2)):
            self.assertIs(catalog.update(self.path, "url", catalog.parse_list, current), current)
        self.assertEqual(self.path.read_bytes(), database(2))
        self.assertEqual(backup.read_bytes(), database(1))

    def test_primary_catalog_migrates_existing_urls_to_s3(self):
        old = database(1, "raw.githubusercontent.com/example/audio/%%")
        self.path.write_bytes(old)
        current = catalog.parse_list(old)
        s3 = database(1, "https://s3.spb.sprinthost.ru/example/%%.mp3")
        with patch.object(catalog, "fetch", return_value=s3) as fetch:
            updated = catalog.update(self.path, catalog.LIST_URL, catalog.parse_list, current,
                                     fallback_url=catalog.LIST_FALLBACK_URL)
        fetch.assert_called_once_with(catalog.LIST_URL)
        self.assertEqual(updated.replacements, {"1": "https://s3.spb.sprinthost.ru/example/1.mp3"})
        self.assertEqual(self.path.read_bytes(), s3)

    def test_fallback_requires_no_valid_local_catalog(self):
        for failure in (TimeoutError(), b"{"):
            with self.subTest(failure=failure), patch.object(
                catalog, "fetch", side_effect=[failure, database(1), failure],
            ) as fetch:
                options = {"fallback_url": catalog.LIST_FALLBACK_URL}
                with self.assertLogs("fkc_catalog", level="WARNING"):
                    current = catalog.update(self.path, catalog.LIST_URL, catalog.parse_list, **options)
                self.assertIn("1", current.replacements)
                with self.assertRaises((TimeoutError, ValueError)):
                    catalog.update(self.path, catalog.LIST_URL, catalog.parse_list, current, **options)
                self.assertEqual(fetch.call_args_list, [
                    call(catalog.LIST_URL), call(catalog.LIST_FALLBACK_URL), call(catalog.LIST_URL),
                ])
                self.assertEqual(self.path.read_bytes(), database(1))

    def test_rejects_malformed_block_template(self):
        for data in ({"album": {}, "artists": ["invalid"]}, {"album": {"cover": []}}):
            with self.subTest(data=data), self.assertRaises(ValueError):
                catalog.parse_block(json.dumps({"items": [{"data": data}]}).encode())

    async def test_corrupt_primary_uses_backup(self):
        self.path.write_bytes(b"bad")
        self.path.with_suffix(".json.bak").write_bytes(database(1))
        with patch.object(catalog, "fetch", side_effect=TimeoutError()), patch("builtins.print"):
            self.proxy.running()
            self.assertIn("1", self.proxy.repl)
            self.proxy.done()

    async def test_first_boot_without_network_then_recover(self):
        available = threading.Event()
        recovered = asyncio.Event()
        states = []

        def fetch(url):
            if not available.is_set() or url != catalog.LIST_URL:
                raise TimeoutError()
            return database(42)

        def status(event, flush):
            states.append(json.loads(event.removeprefix("FKC_EVENT "))["database"])
            if states[-1] == "offline":
                available.set()
            elif states[-1] == "online":
                recovered.set()

        with patch.object(catalog, "fetch", fetch), patch.object(proxy, "RETRY_SECONDS", 1), \
                patch("builtins.print", side_effect=status):
            self.proxy.running()
            self.assertFalse(self.proxy.repl)
            self.assertIsNotNone(self.proxy.meta.tpl_track)
            self.assertEqual(self.proxy.block_tpl["type"], "album_item")
            await asyncio.wait_for(recovered.wait(), 4)
            self.proxy.done()
        self.assertEqual(states, ["loading", "offline", "online"])
        self.assertEqual(self.proxy.repl, {"42": "https://example.org/audio/42"})

    async def test_temporary_failures_expire(self):
        for code, ttl in [(None, 30), (404, 1800), (429, 17), (500, 60), (503, 60)]:
            tid = str(code)
            error = HTTPError("url", code, "", {"Retry-After": "17"}, None) if code else TimeoutError()
            fetch = Mock(side_effect=[error, {"id": tid}])
            with self.subTest(code=code), patch.object(self.proxy, "fetch_public_track", fetch):
                before = time.monotonic()
                self.assertIsNone(await self.proxy.track_dto(tid))
                self.assertIsNone(await self.proxy.track_dto(tid))
                self.assertEqual(fetch.call_count, 1)
                self.assertAlmostEqual(self.proxy.public_tracks[tid][0] - before, ttl, delta=2)
                self.proxy.public_tracks[tid] = (0, None)
                self.assertEqual(await self.proxy.track_dto(tid), {"id": tid})
                self.assertEqual(fetch.call_count, 2)

    async def test_parallel_tracks_deduplicate_and_preserve_order(self):
        lock = threading.Lock()
        active = peak = 0

        def fetch(tid):
            nonlocal active, peak
            with lock:
                active += 1
                peak = max(active, peak)
            time.sleep(0.03)
            with lock:
                active -= 1
            return {"id": tid}

        ids = list(map(str, range(16)))
        with patch.object(self.proxy, "fetch_public_track", side_effect=fetch) as mocked:
            first, second = await asyncio.gather(self.proxy.track_dtos(ids + ids), self.proxy.track_dtos(ids))
        self.assertEqual(list(first), ids)
        self.assertEqual(mocked.call_count, len(ids))
        self.assertGreater(peak, 1)
        self.assertLessEqual(peak, 6)
        first["1"]["title"] = "modified"
        self.assertEqual(second["1"], {"id": "1"})

    async def test_skip_binary_response(self):
        flow = Mock()
        flow.metadata = {}
        flow.request.host = "api.music.yandex.net"
        flow.request.path = "/binary"
        flow.request.headers = {}
        flow.response.headers = {"Content-Type": "application/octet-stream"}
        flow.response.raw_content = b"binary"
        await self.proxy.response(flow)
        flow.response.get_text.assert_not_called()
