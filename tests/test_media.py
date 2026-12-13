import asyncio
import io
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path
from urllib.parse import urlsplit
from unittest.mock import Mock, patch

import fkc_audio
import fkc_media as media
import fkc_proxy as proxy


class MediaTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        with patch.object(proxy, "CACHE_DIR", self.root):
            self.proxy = proxy.FkcProxy()
        self.proxy.repl = {"1": "url"}
        self.media = self.proxy.media
        self.addCleanup(self.proxy.done)
        self.cache = self.media.cache
        self.ctx = patch.object(proxy, "ctx", Mock())
        self.ctx.start()
        self.addCleanup(self.ctx.stop)

    def test_interrupted_publication_keeps_previous_audio(self):
        old = self.cache.save("1", "v1", b"old", "mp3", 128)
        replace = Path.replace

        def fail_manifest(path, target):
            if target.suffix == ".json":
                raise OSError("disk full")
            return replace(path, target)

        with patch.object(Path, "replace", fail_manifest), self.assertRaises(OSError):
            self.cache.save("1", "v2", b"new", "mp3", 320)
        restarted = media.AudioCache(self.root)
        self.assertIsNone(restarted.lookup("1", "v2"))
        self.assertEqual(restarted.lookup("1", "v1"), old)
        self.assertEqual(old.path(self.root, "1").read_bytes(), b"old")
        self.assertEqual(list(self.root.glob("*.part")), [])

    def test_detects_corruption_and_deleted_files(self):
        info = self.cache.save("1", "url", b"12345", "mp3", 320)
        (self.root / "1.part").touch()
        orphan = self.root / ("1." + "a" * 64 + ".audio")
        orphan.touch()
        self.cache.start()
        self.assertFalse((self.root / "1.part").exists())
        self.assertFalse(orphan.exists())
        self.assertEqual(self.cache.lookup("1", "url"), info)
        path = info.path(self.root, "1")
        self.assertIsNone(self.cache.lookup("1", "other"))
        path.write_bytes(b"54321")
        self.assertIsNone(media.AudioCache(self.root).lookup("1", "url"))
        path.write_bytes(b"12")
        self.assertIsNone(self.cache.lookup("1", "url"))
        path.unlink()
        self.assertIsNone(self.cache.lookup("1", "url"))

    def test_range_and_head(self):
        info = self.cache.save("1", "url", b"0123456789", "mp3", 320)
        cases = [
            ("", 200, b"0123456789", None),
            ("bytes=0-1", 206, b"01", "bytes 0-1/10"),
            ("BYTES=0-1", 206, b"01", "bytes 0-1/10"),
            ("bytes=8-", 206, b"89", "bytes 8-9/10"),
            ("bytes=-3", 206, b"789", "bytes 7-9/10"),
            ("bytes=8-99", 206, b"89", "bytes 8-9/10"),
            ("bytes=10-", 416, b"", "bytes */10"),
            ("bytes=7-2", 416, b"", "bytes */10"),
            ("bytes=-0", 416, b"", "bytes */10"),
        ]
        for value, status, data, content_range in cases:
            with self.subTest(value=value):
                res = self.proxy.local_response("1", info, value)
                self.assertEqual((res.status_code, res.content), (status, data))
                self.assertEqual(res.headers.get("Content-Range"), content_range)
        head = self.proxy.local_response("1", info, "", head=True)
        self.assertEqual(head.content, b"")
        self.assertEqual(head.headers["Content-Length"], "10")
        reader = Mock(wraps=io.BytesIO(b"0123456789"))
        with patch.object(Path, "open") as opened:
            opened.return_value.__enter__.return_value = reader
            self.proxy.local_response("1", info, "bytes=3-4")
        reader.seek.assert_called_once_with(3)
        reader.read.assert_called_once_with(2)

    @staticmethod
    def flow(path):
        flow = Mock()
        flow.client_conn.sockname = ("127.0.0.1", 8080)
        flow.metadata = {}
        flow.request = proxy.http.Request.make("GET", "https://" + proxy.FKC_HOST + path)
        return flow

    async def test_aac_consistency_across_apis_and_xml(self):
        self.cache.save("1", "url", b"audio", "aac-mp4", 256)
        body, _, _ = await self.proxy.handle_file_info("/file-info", {"trackId": "1"}, {"error": 404})
        self.assertEqual((body["codec"], body["bitrate"], body["size"]), ("aac-mp4", 256, 5))
        self.assertTrue(body["url"].endswith("1.m4a"))
        old, _, _ = await self.proxy.handle_file_info("/tracks/1/download-info", {}, {})
        entry = old["result"][0]
        self.assertEqual((entry["codec"], entry["bitrateInKbps"]), ("aac-mp4", 256))
        xml = self.flow(urlsplit(entry["downloadInfoUrl"]).path)
        await self.proxy.request(xml)
        audio_path = urlsplit(body["url"]).path
        self.assertIn(audio_path.encode(), xml.response.content)
        flow = self.flow("/get-mp3/hash/0" + audio_path)
        await self.proxy.request(flow)
        self.assertEqual(flow.response.headers["Content-Type"], "audio/mp4")
        self.assertEqual(flow.response.content, b"audio")
        for etag, status in ((flow.response.headers["ETag"], 206), ('"old"', 200)):
            ranged = self.flow(audio_path)
            ranged.request.headers.update({"Range": "bytes=0-1", "If-Range": etag})
            await self.proxy.request(ranged)
            self.assertEqual(ranged.response.status_code, status)
        self.cache.save("1", "url", b"different data", "mp3", 128)
        await self.proxy.request(flow)
        await self.proxy.request(xml)
        self.assertEqual(flow.response.status_code, 503)
        self.assertEqual(xml.response.status_code, 503)

    async def test_timeout_preserves_original_and_does_not_cancel(self):
        future = asyncio.get_running_loop().create_future()
        original = {"trackId": "1", "key": "original", "codec": "flac"}
        with patch.object(self.media, "schedule", return_value=future), patch.object(media, "PREPARE_TIMEOUT", 0):
            body, changed, synth = await self.proxy.handle_file_info("/file-info", {}, original.copy())
            self.assertEqual((body, changed, synth), (original, [], False))
            flow = self.flow("/__fkc/mp3/1.mp3")
            await self.proxy.request(flow)
            self.assertEqual(flow.response.status_code, 503)
            self.assertFalse(future.cancelled())
        future.cancel()

    async def test_partial_batch_keeps_unready_track(self):
        info = self.cache.save("1", "url", b"12345", "mp3", 192)
        self.proxy.repl["2"] = "other"
        pending = asyncio.get_running_loop().create_future()
        done = asyncio.get_running_loop().create_future()
        done.set_result(info)
        original = {"trackId": "2", "key": "another", "url": "old"}
        batch = {"fileInfos": [{"trackId": "1", "key": "original", "url": "old"}, original.copy()]}
        with patch.object(self.media, "schedule", side_effect=[done, pending]), patch.object(media, "PREPARE_TIMEOUT", 0):
            body, changed, _ = await self.proxy.handle_file_info("/file-info/batch", {"trackIds": "1,2"}, batch)
        first, second = body["fileInfos"]
        self.assertEqual(changed, ["1"])
        self.assertNotIn("key", first)
        self.assertEqual(first["size"], 5)
        self.assertEqual(second, original)
        pending.cancel()

    async def test_failed_download_can_retry(self):
        with patch.object(self.media, "download", side_effect=TimeoutError()), self.assertLogs("fkc_media"):
            self.assertIsNone(await self.media.schedule("1", "url", media.PLAY))
        self.assertFalse(self.media.jobs)
        self.cache.save("1", "url", b"abc", "mp3", 192)
        self.assertTrue(await self.media.schedule("1", "url", media.PLAY))

    async def test_source_change_discards_stale_result(self):
        old = self.cache.save("1", "url", b"abc", "mp3", 192)
        future = asyncio.get_running_loop().create_future()

        def schedule(*args):
            self.proxy.repl["1"] = "new"
            future.set_result(old)
            return future

        with patch.object(self.media, "schedule", side_effect=schedule):
            self.assertEqual(await self.proxy.prepared(["1"], media.PLAY), {})

    async def test_new_source_waits_for_previous_publication(self):
        started = threading.Event()
        release = threading.Event()

        def download(url, target):
            if url == "old":
                started.set()
                if not release.wait(5):
                    raise TimeoutError()
            target.write_bytes(url.encode())

        def convert(tid, src, source):
            return self.cache.save(tid, src, source.read_bytes(), "mp3", 128)

        with patch.object(self.media, "download", side_effect=download) as fetch, \
                patch.object(self.media, "convert", side_effect=convert):
            old = self.media.schedule("1", "old", media.SINGLE)
            try:
                self.assertTrue(await asyncio.to_thread(started.wait, 3))
                new = self.media.schedule("1", "new", media.PLAY)
                same = self.media.schedule("1", "new", media.PLAY)
                self.assertFalse(new.done())
            finally:
                release.set()
            results = await asyncio.wait_for(asyncio.gather(old, new, same), 5)
        self.assertEqual([info.src for info in results], ["old", "new", "new"])
        self.assertEqual(fetch.call_count, 2)
        self.assertEqual(self.cache.lookup("1", "new"), results[1])

    async def test_stop_keeps_open_download_until_thread_finishes(self):
        started = threading.Event()
        release = threading.Event()
        temp_path = []

        def download(url, target):
            temp_path.append(target)
            with target.open("wb") as file:
                started.set()
                if not release.wait(5):
                    raise TimeoutError()
                file.write(b"audio")

        with patch.object(self.media, "download", side_effect=download), \
                patch.object(self.media, "convert") as convert:
            result = self.media.schedule("1", "url", media.PLAY)
            try:
                self.assertTrue(await asyncio.to_thread(started.wait, 3))
                self.media.close()
                await asyncio.sleep(0)
                self.assertTrue(result.cancelled())
                self.assertTrue(temp_path[0].exists())
            finally:
                release.set()
            async with asyncio.timeout(3):
                while temp_path[0].parent.exists():
                    await asyncio.sleep(0.01)
            convert.assert_not_called()

    def test_slow_download_has_total_deadline(self):
        response = io.BytesIO(b"audio")
        response.headers = {}
        with patch("urllib.request.urlopen", return_value=response), \
                patch.object(media.time, "monotonic", side_effect=[0, media.DOWNLOAD_TIMEOUT + 1]):
            with self.assertRaises(TimeoutError):
                self.media.download("https://example.org/audio", self.root / "source")

    async def test_parallel_limits_and_deduplication(self):
        lock = threading.Lock()
        active = [0, 0]
        peaks = [0, 0]

        def work(index):
            with lock:
                active[index] += 1
                peaks[index] = max(peaks[index], active[index])
            time.sleep(0.04)
            with lock:
                active[index] -= 1

        def download(url, target):
            work(0)

        def convert(tid, src, source):
            work(1)
            return self.cache.save(tid, src, b"track", "mp3", 320)

        with patch.object(self.media, "download", side_effect=download) as mocked, \
                patch.object(self.media, "convert", side_effect=convert):
            jobs = [self.media.schedule(str(i), "url", media.BATCH) for i in range(12)]
            self.assertIs(jobs[-1], self.media.schedule("11", "url", media.PLAY))
            self.assertEqual(self.media.jobs["11"].priority, media.PLAY)
            results = await asyncio.wait_for(asyncio.gather(*jobs), 5)
            self.assertTrue(all(results))
            self.assertEqual(mocked.call_count, 12)
            self.assertFalse(self.media.jobs)
        self.assertLessEqual(peaks[0], 4)
        self.assertLessEqual(peaks[1], 2)
        self.assertGreater(min(peaks), 1)

    async def test_download_convert_and_reuse(self):
        path = self.root / "source.flac"
        subprocess.run([proxy.FFMPEG, "-loglevel", "error", "-f", "lavfi", "-i",
                        "sine=frequency=440:duration=0.5", str(path)], check=True)
        response = io.BytesIO(path.read_bytes())
        response.headers = {"Content-Length": str(path.stat().st_size)}
        self.proxy.repl["1"] = "https://example.org/source"
        with patch("urllib.request.urlopen", return_value=response) as fetch:
            body, _, _ = await self.proxy.handle_file_info("/file-info", {"trackId": "1"}, {})
            self.assertEqual(body["codec"], "mp3")
            flow = self.flow("/__fkc/mp3/1.mp3")
            await self.proxy.request(flow)
            self.assertEqual(flow.response.status_code, 200)
            self.assertEqual(flow.response.headers["Content-Type"], "audio/mpeg")
            self.assertEqual(len(flow.response.content), body["size"])
            self.assertEqual(fetch.call_count, 1)

    def test_real_ffmpeg_conversion(self):
        for ext, codec in (("ogg", "mp3"), ("mp3", "mp3"), ("m4a", "aac-mp4")):
            with self.subTest(ext=ext):
                path = self.root / ("tone." + ext)
                subprocess.run([proxy.FFMPEG, "-loglevel", "error", "-f", "lavfi", "-i",
                                "sine=frequency=440:duration=0.5", str(path)], check=True)
                data, kind, bitrate = fkc_audio.prepare(path, proxy.FFMPEG)
                self.assertEqual(kind, codec)
                self.assertGreater(bitrate, 0)
                if kind == "mp3":
                    self.assertGreater(fkc_audio.frame_len(data, 0), 0)
                else:
                    self.assertEqual(data, path.read_bytes())
                    converted, codec, _ = fkc_audio.prepare(path, proxy.FFMPEG, force_mp3=True)
                    self.assertEqual(codec, "mp3")
                    self.assertGreater(fkc_audio.frame_len(converted, 0), 0)
