"""Очередь подготовки и проверенный дисковый кэш аудио."""
import asyncio
import hashlib
import json
import logging
import re
import shutil
import tempfile
import threading
import time
import urllib.request
from dataclasses import asdict, dataclass
from pathlib import Path

import fkc_audio
from fkc_catalog import UA, atomic_write

log = logging.getLogger(__name__)
PLAY, SINGLE, BATCH = range(3)
PREPARE_TIMEOUT = 30
DOWNLOAD_TIMEOUT = 90
MAX_DOWNLOADS = 4
MAX_CONVERSIONS = 2
FORMATS = {"mp3": ("mp3", "audio/mpeg"), "aac-mp4": ("m4a", "audio/mp4")}


@dataclass(frozen=True)
class AudioInfo:
    src: str
    codec: str
    bitrate: int
    size: int
    sha256: str
    force_mp3: bool = False

    @property
    def extension(self):
        return FORMATS[self.codec][0]

    @property
    def mime(self):
        return FORMATS[self.codec][1]

    def path(self, directory, tid):
        return directory / f"{tid}.{self.sha256}.audio"


def fingerprint(path):
    stat = path.stat()
    return stat.st_ino, stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns


class AudioCache:
    def __init__(self, directory: Path, force_mp3=False):
        self.force_mp3 = force_mp3
        self.directory = directory
        self.verified = {}

    def start(self):
        self.directory.mkdir(parents=True, exist_ok=True)
        # После аварийной остановки мог остаться .part или уже переименованный
        # файл, который ещё не успели записать в манифест.
        for path in self.directory.iterdir():
            if re.fullmatch(r"\d+\.download\.[\w-]+\.part", path.name) and path.is_dir() and not path.is_symlink():
                try:
                    shutil.rmtree(path)
                except OSError:
                    log.warning("[fkc] не удалось удалить %s", path.name)
                continue
            match = re.fullmatch(r"(\d+)\.[0-9a-f]{64}\.audio", path.name)
            if match:
                tid = match.group(1)
                info = self.manifest(tid)
                if info and path == info.path(self.directory, tid):
                    continue
                if not info and (self.directory / f"{tid}.json").exists():
                    continue  # манифест временно недоступен
            elif not re.fullmatch(r"\d+(?:\..+)?\.part", path.name):
                continue
            try:
                path.unlink(missing_ok=True)
            except OSError:
                log.warning("[fkc] не удалось удалить %s", path.name)

    def manifest(self, tid):
        try:
            raw = (self.directory / f"{tid}.json").read_bytes()
            info = AudioInfo(**json.loads(raw))
            if (info.codec in FORMATS and isinstance(info.bitrate, int) and info.bitrate > 0
                    and isinstance(info.size, int) and info.size > 0 and re.fullmatch("[0-9a-f]{64}", info.sha256)):
                return info
        except (OSError, ValueError, TypeError):
            pass
        return None

    def lookup(self, tid, src):
        info = self.manifest(tid)
        if not info or info.src != src or info.force_mp3 != self.force_mp3:
            return None
        path = info.path(self.directory, tid)
        try:
            stamp = fingerprint(path)
            if stamp[1] != info.size:
                return None
            # Хэшируем один раз после перезапуска или изменения файла, не на каждую перемотку.
            if self.verified.get(tid) != (info, stamp):
                digest = hashlib.sha256()
                with path.open("rb") as f:
                    for chunk in iter(lambda: f.read(256 * 1024), b""):
                        digest.update(chunk)
                if digest.hexdigest() != info.sha256 or fingerprint(path) != stamp:
                    return None
                self.verified[tid] = (info, stamp)
            return info
        except OSError:
            return None

    def save(self, tid, src, data, codec, bitrate):
        old = self.manifest(tid)
        info = AudioInfo(src, codec, bitrate, len(data), hashlib.sha256(data).hexdigest(), self.force_mp3)
        self.directory.mkdir(parents=True, exist_ok=True)
        path = info.path(self.directory, tid)
        atomic_write(path, data)
        # Только замена манифеста переключает читателей на новую версию.
        try:
            atomic_write(self.directory / f"{tid}.json", json.dumps(asdict(info)).encode())
        except OSError:
            if not old or old.sha256 != info.sha256:
                path.unlink(missing_ok=True)
            raise
        self.verified[tid] = (info, fingerprint(path))
        obsolete = old.path(self.directory, tid) if old else self.directory / f"{tid}.audio"
        if obsolete != path:
            try:
                obsolete.unlink(missing_ok=True)
            except OSError:
                log.warning("[fkc] не удалось удалить %s", obsolete.name)
        return info


@dataclass
class Job:
    src: str
    priority: int
    result: asyncio.Future
    state: str = "CHECKING"


class Media:
    """Один запрос на трек, общая очередь для всех клиентов."""
    def __init__(self, directory, ffmpeg, force_mp3=False):
        self.cache = AudioCache(directory, force_mp3)
        self.ffmpeg = ffmpeg
        self.jobs = {}
        self.workers = set()
        self.checks = set()
        self.readers = asyncio.Semaphore(4)
        self.conversions = threading.BoundedSemaphore(MAX_CONVERSIONS)
        self.closed = threading.Event()

    def close(self):
        self.closed.set()
        for task in self.workers | self.checks:
            task.cancel()
        for job in self.jobs.values():
            job.result.cancel()

    def schedule(self, tid, src, priority):
        job = self.jobs.get(tid)
        if job is None:
            job = Job(src, priority, asyncio.get_running_loop().create_future())
            self.jobs[tid] = job
            task = asyncio.create_task(self.check_cache(tid, job))
            self.checks.add(task)
            task.add_done_callback(self.checks.discard)
        elif job.src == src:
            job.priority = min(job.priority, priority)
        else:
            # Публикация двух версий одного трека должна оставаться последовательной.
            return asyncio.create_task(self.after_previous(tid, src, priority, job))
        return job.result

    async def after_previous(self, tid, src, priority, previous):
        await asyncio.shield(previous.result)
        if not self.closed.is_set():
            return await asyncio.shield(self.schedule(tid, src, priority))

    async def check_cache(self, tid, job):
        try:
            async with self.readers:
                info = await asyncio.to_thread(self.cache.lookup, tid, job.src)
        except Exception as e:
            log.warning("[fkc] ошибка проверки кэша %s: %s", tid, e)
            info = None
        if info:
            self.finish(tid, job, info)
            return
        job.state = "QUEUED"
        if len(self.workers) < MAX_DOWNLOADS:
            self.workers.add(asyncio.create_task(self.worker()))

    def finish(self, tid, job, info):
        job.state = "READY" if info else "FAILED"
        if not job.result.done():
            job.result.set_result(info)
        self.jobs.pop(tid, None)

    @staticmethod
    def download(src, path):
        deadline = time.monotonic() + DOWNLOAD_TIMEOUT
        req = urllib.request.Request(src, headers={"User-Agent": UA})
        with urllib.request.urlopen(req, timeout=PREPARE_TIMEOUT) as response, path.open("wb") as target:
            for chunk in iter(lambda: response.read1(256 * 1024), b""):
                if time.monotonic() >= deadline:
                    raise TimeoutError("истекло время загрузки аудио")
                target.write(chunk)
            expected = response.headers.get("Content-Length")
            if expected and target.tell() != int(expected):
                raise OSError("аудиофайл загружен не полностью")

    def convert(self, tid, src, source):
        data, codec, bitrate = fkc_audio.prepare(source, self.ffmpeg, self.cache.force_mp3)
        if not self.closed.is_set():
            return self.cache.save(tid, src, data, codec, bitrate)

    def prepare_job(self, tid, src):
        self.cache.directory.mkdir(parents=True, exist_ok=True)
        # Рабочий поток владеет временным каталогом до закрытия всех файлов.
        with tempfile.TemporaryDirectory(dir=self.cache.directory, prefix=f"{tid}.download.", suffix=".part") as directory:
            source = Path(directory) / "source"
            self.download(src, source)
            with self.conversions:
                if not self.closed.is_set():
                    return self.convert(tid, src, source)

    async def worker(self):
        while True:
            # При повторном запросе воспроизведения поднимаем приоритет уже ожидающего трека.
            queued = (t for t, j in self.jobs.items() if j.state == "QUEUED")
            tid = min(queued, key=lambda t: self.jobs[t].priority, default=None)
            if tid is None:
                self.workers.discard(asyncio.current_task())
                return
            job = self.jobs[tid]
            job.state = "DOWNLOADING"
            info = None
            try:
                info = await asyncio.to_thread(self.prepare_job, tid, job.src)
            except Exception as e:
                log.warning("[fkc] аудио %s не подготовлено: %s", tid, e)
            finally:
                self.finish(tid, job, info)
