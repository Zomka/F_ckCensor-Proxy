"""Проверка базы и шаблонов API до публикации в памяти и на диске."""
import json
import logging
import os
import tempfile
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

import fkc_meta

UA = "fkc-proxy"
LIST_URL = "https://s3.spb.sprinthost.ru/s3-1030490/list_v2.json"
LIST_FALLBACK_URL = "https://raw.githubusercontent.com/fcensor-data/FkCensorData/refs/heads/main/list_v2.json"
LOG = logging.getLogger(__name__)
ALBUM_URL = "https://api.music.yandex.net/albums/6554919/with-tracks"
BLOCK_URL = "https://api.music.yandex.net/artists/218095/blocks/artist-albums"
DEFAULT_ALBUM = {"volumes": [[{"type": "music", "artists": [], "albums": []}]]}
DEFAULT_BLOCK = {"type": "album_item", "data": {"album": {}, "artists": []}}


def atomic_write(path: Path, data: bytes):
    """Файл и временная копия находятся на одном томе, в том числе в Windows."""
    tmp = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, prefix=path.name + ".", suffix=".part", delete=False) as f:
            tmp = Path(f.name)
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        tmp.replace(path)
    finally:
        if tmp is not None:
            tmp.unlink(missing_ok=True)


def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=30) as response:
        return response.read()


def parse_album(raw):
    album = json.loads(raw)["result"]
    track = album["volumes"][0][0]
    if not isinstance(track, dict) or not track or not isinstance(album.get("customWave", {}), dict):
        raise ValueError("неверный шаблон альбома")
    for objects in (album.get("artists"), track.get("artists"), track.get("albums")):
        if objects and (not isinstance(objects, list) or not all(isinstance(o, dict) for o in objects)):
            raise ValueError("неверный шаблон трека")
    return album


def parse_block(raw):
    item = json.loads(raw)["items"][0]
    data = item["data"]
    artists = data.get("artists", [])
    if (not isinstance(data["album"], dict) or not isinstance(data["album"].get("cover", {}), dict)
            or not isinstance(artists, list) or not all(isinstance(artist, dict) for artist in artists)):
        raise ValueError("нет шаблона блока альбомов")
    return item


def httpsify(url):
    return url if "://" in url else "https://" + url


def with_v(url, v):
    if v is None or v == "":
        return url
    return url + ("&" if "?" in url else "?") + "v=" + str(v)


def build_replacements(data):
    """Повторяет приоритеты src/original/list.mjs: поздний источник первым,
    явная запись tracks побеждает trackIds внутри хранилища."""
    storages = []
    for src in data.get("sources", []):
        if isinstance(src.get("tracksStorages"), list):
            storages = src["tracksStorages"] + storages
    result = {}
    for st in storages:
        tpl = st.get("urlTemplate")

        def from_tpl(raw):
            if isinstance(raw, int) or (isinstance(raw, str) and "://" not in raw):
                return tpl.replace("%%", str(raw)) if tpl else None
            return raw

        for tid, val in (st.get("tracks") or {}).items():
            if tid in result:
                continue
            is_obj = isinstance(val, dict)
            raw = from_tpl(val.get("url") if is_obj else val)
            if isinstance(raw, str) and raw:
                url = with_v(raw, val.get("v")) if is_obj else raw
                result[tid] = httpsify(url)
        if not tpl:
            continue
        for item in st.get("trackIds") or []:
            tid = str(item["id"] if isinstance(item, dict) else item)
            if tid in result:
                continue
            v = item.get("v") if isinstance(item, dict) else None
            result[tid] = httpsify(with_v(tpl.replace("%%", tid), v))
    return result


@dataclass
class Catalog:
    data: dict
    meta: fkc_meta.Meta
    replacements: dict


def parse_list(raw):
    data = json.loads(raw)
    if not isinstance(data, dict) or not isinstance(data.get("sources"), list):
        raise ValueError("нет списка sources")
    for src in data["sources"]:
        if not isinstance(src, dict) or not isinstance(src.get("tracksStorages", []), list):
            raise ValueError("неверный источник")
        for key in ("albums", "artists", "tracks"):
            items = src.get(key, {})
            if not isinstance(items, dict) or any(
                not k.isdecimal() or not isinstance(v, dict) for k, v in items.items()
            ):
                raise ValueError(f"неверные данные {key}")
            for item in items.values():
                if not isinstance(item.get("title", ""), str) or not isinstance(item.get("artists", []), list):
                    raise ValueError(f"неверные поля {key}")
                if any(not isinstance(artist, dict) for artist in item.get("artists", [])):
                    raise ValueError("неверные исполнители")
                volumes = item.get("volumes", [])
                if not isinstance(volumes, list) or any(
                    not isinstance(vol, list) or any(not fkc_meta.norm_id(t).isdecimal() for t in vol)
                    for vol in volumes
                ):
                    raise ValueError("неверный список треков")
                date = item.get("releaseDate")
                if date and (not isinstance(date, str) or not date[:4].isdecimal()):
                    raise ValueError("неверная дата релиза")
        for storage in src.get("tracksStorages", []):
            if (not isinstance(storage, dict) or not isinstance(storage.get("tracks", {}), dict)
                    or not isinstance(storage.get("trackIds", []), list)
                    or (storage.get("trackIds") and "%%" not in (storage.get("urlTemplate") or ""))):
                raise ValueError("неверное хранилище треков")
    meta = fkc_meta.Meta(data)
    replacements = build_replacements(data)
    if not replacements:
        raise ValueError("пустая база замен")
    if any(not isinstance(d, (int, float)) or d < 0 for d in meta.durations.values()):
        raise ValueError("неверная длительность трека")
    for tid, url in replacements.items():
        parsed = urlsplit(url)
        if not tid.isdecimal() or parsed.scheme != "https" or not parsed.hostname:
            raise ValueError("неверный идентификатор или адрес трека")
    return Catalog(data, meta, replacements)


def update(path, url, parse, previous=None, *, fallback_url=None):
    """Получать, проверять и записывать в рабочем потоке. previous уже прошла проверку."""
    try:
        raw = fetch(url)
        value = parse(raw)
    except Exception as error:
        if previous is not None or not fallback_url:
            raise
        LOG.warning("[fkc] основной каталог недоступен (%s), загружаю резервный с GitHub", error)
        raw = fetch(fallback_url)
        value = parse(raw)
    if previous is not None and value.data == previous.data:
        try:
            if path.read_bytes() == raw:
                return previous
        except OSError:
            pass
        atomic_write(path, raw)
        return previous
    if previous is not None:
        atomic_write(path.with_suffix(".json.bak"), json.dumps(previous.data).encode())
    atomic_write(path, raw)
    return value
