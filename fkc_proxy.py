"""F_ckCensor в режиме прокси: аддон mitmproxy для приложения Яндекс Музыки.

Работает с API, а не с файлами клиента:
  * в ответах file-info меняет зашифрованный поток на файл из базы F_ckCensor;
  * собирает ответы для удалённых альбомов, треков и исполнителей;
  * добавляет их в профиль исполнителя и в поиск;
  * отмечает треки из базы знаком (*) в названии.

Запуск: run.cmd или run.sh (mitmdump -s fkc_proxy.py ...).
FKC_DEBUG=1 включает журнал запросов и сохранение тел ответов в logs/.
В журнал попадают номер аккаунта и история прослушивания, поэтому по умолчанию он выключен.
"""
import asyncio
import copy
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
from collections import OrderedDict
from email.utils import parsedate_to_datetime
from http.client import HTTPException
from pathlib import Path
from urllib.parse import parse_qs

import imageio_ffmpeg
from mitmproxy import ctx, http, tls

sys.path.insert(0, str(Path(__file__).resolve().parent))
import fkc_media as media  # noqa: E402
import fkc_catalog as catalog  # noqa: E402
import fkc_meta  # noqa: E402
from fkc_meta import ALBUM_PATH, ARTIST_PATH, TRACKS_PATH, is_custom  # noqa: E402

FFMPEG = imageio_ffmpeg.get_ffmpeg_exe()
DEBUG = os.environ.get("FKC_DEBUG") == "1"
UA = catalog.UA
REFRESH_SECONDS = int(os.environ.get("FKC_REFRESH_SECONDS") or 600)
RETRY_SECONDS = 30
TRACK_CACHE_LIMIT = 2048
# Приложение для Windows задаёт отдельную папку, чтобы кэш переживал обновления.
DATA = Path(os.environ.get("FKC_DATA_DIR") or Path(__file__).resolve().parent)
LOG_DIR = DATA / "logs"
BODY_DIR = LOG_DIR / "bodies"
CACHE = DATA / "list_v2.json"
TEMPLATE_CACHE = DATA / "template_album.json"
BLOCK_CACHE = DATA / "template_block.json"

# Адреса, которые прокси обслуживает сам. Хост реальный, чтобы клиент
# не упёрся в DNS; путь с префиксом /__fkc/ на GitHub не существует.
FKC_HOST = "raw.githubusercontent.com"
FKC_PREFIX = "/__fkc/"
# CSP веб-страницы и настольного приложения не пускает аудио с GitHub, а *.yandex.net пускает.
WEB_HOST = "api.music.yandex.net"
MP3_RE = re.compile(r"/__fkc/mp3/(?:(?P<digest>[0-9a-f]{64})/)?(?P<track>\d+)(?:\.\w+)?$")
DLINFO_RE = re.compile(r"^/__fkc/dlinfo/(?:(?P<digest>[0-9a-f]{64})/)?(?P<track>\d+)$")
COVER_RE = re.compile(r"^/__fkc/cover/(\d+)/")
YANDEX_RE = re.compile(r"(^|\.)yandex\.(net|ru|com)$")
FILEINFO_RE = re.compile(r"file-info|download-info", re.I)
REPORT_RE = re.compile(r"^/plays$|^/rotor/sessions?/[^/]+/?feedbacks|/rotor/sessions/feedbacks")
CACHE_DIR = DATA / "cache"

# Хосты, которые PAC-файл отправляет через прокси; остальное телефон шлёт напрямую.
PAC_PATH = "/proxy.pac"
CERT_PATH = "/cert"
# Прямые адреса сертификата: .cer и .p12 для Windows, .pem для iPhone и Linux.
CERT_FILES = {
    "/cert": ("pem", "application/x-x509-ca-cert"),
    "/cert/pem": ("pem", "application/x-x509-ca-cert"),
    "/cert/cer": ("cer", "application/x-x509-ca-cert"),
    "/cert/p12": ("p12", "application/x-pkcs12"),
}
PAC_HOSTS = (
    "api.music.yandex.net",       # каталог, поиск, file-info: здесь меняются ответы
    "api.music.yandex.ru",        # то же для веб-версии и приложения на компьютере
    FKC_HOST,                     # аудио и обложки из базы раздаёт сам прокси
    "mitm.it",                    # проверка в Safari, что прокси работает
)


def pac_script(ip, port):
    hosts = " ||\n      ".join(f'host == "{h}"' for h in PAC_HOSTS)
    return (f"function FindProxyForURL(url, host) {{\n"
            f"  if ({hosts})\n"
            f'    return "PROXY {ip}:{port}; DIRECT";\n'
            f'  return "DIRECT";\n'
            f"}}\n")


norm_id = fkc_meta.norm_id  # понимает и "id:album", и объекты {"id": ...}


def slug(s):
    return re.sub(r"[^0-9A-Za-z._-]+", "_", s)[:80]


def ensure_cert_files(confdir):
    """Досоздаёт .cer и .p12 из .pem: при переносе сертификата на сервер копируют только .pem."""
    pem = confdir / "mitmproxy-ca-cert.pem"
    if not pem.exists():
        return
    cer, p12 = pem.with_suffix(".cer"), pem.with_suffix(".p12")
    if not cer.exists():
        cer.write_bytes(pem.read_bytes())
    if not p12.exists():
        from cryptography import x509
        from cryptography.hazmat.primitives.serialization import NoEncryption, pkcs12
        cert = x509.load_pem_x509_certificate(pem.read_bytes())
        p12.write_bytes(pkcs12.serialize_key_and_certificates(b"mitmproxy", None, cert, None, NoEncryption()))


def is_web_client(headers):
    """Chromium (браузер, настольное приложение) шлёт Sec-Fetch-Mode или Origin, приложение iOS нет."""
    return "Sec-Fetch-Mode" in headers or "Origin" in headers


def cors_headers(headers):
    origin = headers.get("Origin")
    if not origin:
        return {}
    return {"Access-Control-Allow-Origin": origin, "Access-Control-Allow-Credentials": "true"}


def to_github(flow, url):
    """Перенаправляет запрос на файл базы без cookie и токена Яндекса."""
    keep = {k: flow.request.headers[k] for k in ("User-Agent", "Accept", "Range") if k in flow.request.headers}
    flow.metadata["fkc_cors"] = cors_headers(flow.request.headers)
    flow.request.headers = http.Headers([(k.encode(), v.encode()) for k, v in keep.items()])
    flow.request.url = url


def retry_after(value):
    if not value:
        return 60
    try:
        return max(0, int(value))
    except ValueError:
        try:
            return max(0, parsedate_to_datetime(value).timestamp() - time.time())
        except (TypeError, ValueError, OverflowError):
            return 60


class FkcProxy:
    def __init__(self):
        self.repl = {}
        self.media = media.Media(CACHE_DIR, FFMPEG, force_mp3=os.environ.get("FKC_FORCE_MP3") == "1")
        self.public_tracks = OrderedDict()
        self.pending_tracks = {}
        self.track_limit = asyncio.Semaphore(6)
        self.refreshers = []
        self.n = 0
        self.phones = set()

    def load(self, loader):
        self.media.cache.start()
        if DEBUG:
            BODY_DIR.mkdir(parents=True, exist_ok=True)

    @staticmethod
    def read_cache(paths, parse, default):
        for path in paths:
            try:
                return parse(path.read_bytes())
            except FileNotFoundError:
                continue
            except Exception as e:
                ctx.log.warn(f"[fkc] пропускаю {path.name}: {e}")
        return default

    def running(self):
        self.template = self.read_cache([TEMPLATE_CACHE], catalog.parse_album, catalog.DEFAULT_ALBUM)
        self.block_tpl = self.read_cache([BLOCK_CACHE], catalog.parse_block, catalog.DEFAULT_BLOCK)
        current = self.read_cache([CACHE, CACHE.with_suffix(".json.bak")], catalog.parse_list, None)
        self.use_list(current)
        try:
            ensure_cert_files(Path(ctx.options.confdir).expanduser())
        except (OSError, ValueError) as e:
            ctx.log.warn(f"[fkc] не создались файлы сертификата: {e}")
        self.print_phone_hint()
        self.report_status("cache" if current else "loading")
        # Медленный API шаблонов не задерживает загрузку базы или выдачу PAC.
        self.refreshers.append(asyncio.create_task(self.refresh(
            CACHE, catalog.LIST_URL, catalog.parse_list, fallback_url=catalog.LIST_FALLBACK_URL,
        )))
        for path, url, parse in (
            (TEMPLATE_CACHE, catalog.ALBUM_URL, catalog.parse_album),
            (BLOCK_CACHE, catalog.BLOCK_URL, catalog.parse_block),
        ):
            self.refreshers.append(asyncio.create_task(self.refresh(path, url, parse)))

    def report_status(self, database):
        # Машинное событие для окна Windows, независимо от формата логов mitmproxy.
        print("FKC_EVENT " + json.dumps({"event": "ready", "database": database,
                                         "tracks": len(self.repl), "albums": len(self.meta.albums)}), flush=True)

    def use_list(self, current):
        self.current = current
        self.meta = current.meta if current else fkc_meta.Meta({})
        self.meta.set_template(self.template)
        self.repl = current.replacements if current else {}
        self.artist_cache = set()
        ctx.log.info(f"[fkc] в базе {len(self.repl)} аудиозамен, {len(self.meta.albums)} альбомов")

    async def refresh(self, path, url, parse, *, fallback_url=None):
        while True:
            try:
                previous = self.current if path == CACHE else None
                value = await asyncio.to_thread(
                    catalog.update, path, url, parse, previous, fallback_url=fallback_url,
                )
                if path == TEMPLATE_CACHE:
                    self.meta.set_template(value)
                    self.template = value
                    return
                if path == BLOCK_CACHE:
                    self.block_tpl = value
                    return
                if value is not previous:
                    self.use_list(value)
                self.report_status("online")
                delay = REFRESH_SECONDS
            except Exception as e:
                ctx.log.warn(f"[fkc] не удалось обновить {path.name} ({e}), повторю позже")
                if path == CACHE:
                    self.report_status("cache" if self.current else "offline")
                delay = min(RETRY_SECONDS, REFRESH_SECONDS)
            await asyncio.sleep(max(1, delay))

    def done(self):
        self.media.close()
        for task in self.refreshers + list(self.pending_tracks.values()):
            task.cancel()

    @staticmethod
    def print_phone_hint():
        if ctx.options.listen_host in ("127.0.0.1", "localhost", "::1"):
            return
        import ipaddress
        import socket
        try:
            ips = {a[4][0] for a in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET)}
        except OSError:
            return
        # адреса домашней сети; 192.168.x.x первыми, туннели VPN обычно в 172.16.0.0/12
        rank = {"192.168.": 0, "10.": 1}
        home = sorted((ip for ip in ips if ipaddress.ip_address(ip).is_private and not ip.startswith("127.")),
                      key=lambda ip: next((v for k, v in rank.items() if ip.startswith(k)), 2))
        port = ctx.options.listen_port or 8080
        for ip in home[:3]:
            ctx.log.info(f"[fkc] Для iPhone: сертификат http://{ip}:{port}/cert , "
                         f"прокси «Авто» http://{ip}:{port}/proxy.pac")
        if len(home) > 1:
            ctx.log.info("[fkc] Адресов несколько: берите тот, что из вашей домашней сети (обычно 192.168.x.x)")

    def log(self, rec):
        if not DEBUG:
            return
        rec["t"] = time.strftime("%H:%M:%S")
        with open(LOG_DIR / "flows.jsonl", "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")

    def dump(self, flow, tag, text):
        if not DEBUG:
            return
        self.n += 1
        name = f"{self.n:04d}-{tag}-{slug(flow.request.host + flow.request.path.split('?')[0])}.txt"
        (BODY_DIR / name).write_text(
            f"{flow.request.method} {flow.request.pretty_url}\n\n{text}", encoding="utf-8")

    def http_connect(self, flow: http.HTTPFlow):
        if not DEBUG:
            return
        with open(LOG_DIR / "connect.log", "a", encoding="utf-8") as f:
            f.write(f"{time.strftime('%H:%M:%S')} {flow.client_conn.peername[0]} CONNECT {flow.request.host}:{flow.request.port}\n")

    def client_connected(self, client):
        ip = client.peername[0]
        if ip not in self.phones and ip not in ("127.0.0.1", "::1", client.sockname[0]):
            self.phones.add(ip)
            ctx.log.info(f"[fkc] подключилось устройство {ip}")

    def tls_failed_client(self, data: tls.TlsData):
        sni = data.context.client.sni
        err = data.conn.error
        ctx.log.warn(f"[fkc] !!! КЛИЕНТ ОТВЕРГ СЕРТИФИКАТ для {sni}: {err}  ← pinning или CA не доверен")
        self.log({"event": "tls_failed_client", "client": data.context.client.peername[0], "sni": sni, "error": str(err)})

    async def request(self, flow: http.HTTPFlow):
        if DEBUG:
            self.log({"event": "request", "client": flow.client_conn.peername[0], "method": flow.request.method,
                      "url": flow.request.pretty_url[:120], "local": list(flow.client_conn.sockname[:2])})
        local = self.local_path(flow)
        if local == PAC_PATH:
            self.log({"event": "pac", "client": flow.client_conn.peername[0], "scheme": flow.request.scheme})
            flow.response = http.Response.make(200, pac_script(*flow.client_conn.sockname[:2]).encode(),
                                               {"Content-Type": "application/x-ns-proxy-autoconfig",
                                                "Cache-Control": "no-cache"})
            return
        if local in CERT_FILES:  # сертификат без захода на mitm.it
            ext, mime = CERT_FILES[local]
            cert = Path(ctx.options.confdir).expanduser() / f"mitmproxy-ca-cert.{ext}"
            try:
                data = await asyncio.to_thread(cert.read_bytes)
            except OSError as e:
                ctx.log.warn(f"[fkc] сертификат {cert.name} недоступен: {e}")
                flow.response = http.Response.make(503, b"certificate unavailable")
                return
            flow.response = http.Response.make(200, data, {
                "Content-Type": mime,
                "Content-Disposition": f'attachment; filename="{cert.name}"'})
            return
        if local is not None:  # прочие запросы к самому прокси не пересылаем по кругу
            flow.response = http.Response.make(404, b"F_ckCensor proxy: /proxy.pac, /cert, /cert/cer, /cert/p12\n",
                                               {"Content-Type": "text/plain; charset=utf-8"})
            return
        path = flow.request.path.split("?")[0]
        if flow.request.host not in (FKC_HOST, WEB_HOST) or not path.startswith(("/__fkc/", "/get-mp3/")):
            return
        if "/__fkc/" not in path:
            return
        flow.metadata["fkc_own"] = True
        cors = cors_headers(flow.request.headers)
        if flow.request.method == "OPTIONS":
            flow.response = http.Response.make(204, b"", {**cors, "Access-Control-Allow-Methods": "GET, HEAD",
                                                          "Access-Control-Allow-Headers": "Range"})
            return

        m = COVER_RE.search(path)
        if m:  # обложка альбома из базы; размер из %% не важен
            cover = (self.meta.albums.get(m.group(1)) or {}).get("coverUri")
            if not cover:
                flow.response = http.Response.make(404, b"no cover")
                return
            flow.metadata["fkc_cover"] = True
            to_github(flow, catalog.httpsify(cover))
            return

        dlinfo = DLINFO_RE.search(path)
        match = dlinfo or MP3_RE.search(path)
        if not match:
            return
        tid = match["track"]
        if tid not in self.repl:
            flow.response = http.Response.make(404, b"not in base", cors)
            return
        info = (await self.prepared([tid], media.PLAY)).get(tid)
        if not info or (match["digest"] and match["digest"] != info.sha256):
            flow.response = self.unavailable(cors)
            return
        if dlinfo:  # клиент сам соберёт /get-mp3/<md5>/<ts><path>
            xml = (
                '<?xml version="1.0" encoding="utf-8"?>\n<download-info>'
                f"<host>{flow.request.host}</host><path>{self.audio_path(tid, info)}</path>"
                "<ts>0</ts><region>-1</region><s>fkc</s></download-info>"
            )
            flow.response = http.Response.make(200, xml, {**cors, "Content-Type": "text/xml; charset=utf-8"})
            self.log({"event": "serve_dlinfo", "track": tid})
            return
        rng = flow.request.headers.get("Range", "")
        validator = flow.request.headers.get("If-Range")
        if validator is not None and validator != f'"{info.sha256}"':
            rng = ""
        try:
            async with self.media.readers:
                flow.response = await asyncio.to_thread(
                    self.local_response, tid, info, rng, flow.request.method == "HEAD"
                )
        except OSError as e:
            ctx.log.warn(f"[fkc] файл {tid} изменился при чтении: {e}")
            flow.response = self.unavailable(cors)
            return
        flow.response.headers.update(cors)
        self.log({"event": "serve_mp3_local", "track": tid, "range": rng,
                  "status": flow.response.status_code, "bytes": len(flow.response.raw_content)})
        ctx.log.info(f"[fkc] <<< аудио {tid} из кэша: {rng or 'весь'} → HTTP {flow.response.status_code}")

    @staticmethod
    def unavailable(cors):
        return http.Response.make(503, b"audio not ready",
                                  {**cors, "Retry-After": "3", "Cache-Control": "no-store"})

    @staticmethod
    def local_path(flow):
        """Путь прямого запроса к самому прокси, иначе None.
        Схема любая: iOS 26 скачивает PAC по https://, даже если указан http://."""
        local = flow.client_conn.sockname
        if local and flow.request.port == local[1] and flow.request.host in (local[0], "localhost", "127.0.0.1"):
            return flow.request.path.split("?")[0]
        return None

    def responseheaders(self, flow: http.HTTPFlow):
        if flow.metadata.get("fkc_cover"):
            flow.response.headers["Content-Type"] = "image/jpeg"
        flow.response.headers.update(flow.metadata.get("fkc_cors") or {})

    async def prepared(self, ids, priority):
        tasks = {}
        for tid in ids:
            if tid in self.repl and tid not in tasks:
                # Первый запрошенный трек пакета ставим впереди остальной фоновой подготовки.
                rank = media.SINGLE if priority == media.BATCH and not tasks else priority
                tasks[tid] = self.media.schedule(tid, self.repl[tid], rank)
        if not tasks:
            return {}
        # Один срок ожидания на весь запрос. Скачивание продолжается для следующего обращения.
        done, _ = await asyncio.wait(tasks.values(), timeout=media.PREPARE_TIMEOUT)
        ready = {}
        for tid, task in tasks.items():
            if task in done and not task.cancelled():
                info = task.result()
                if info and info.src == self.repl.get(tid):
                    ready[tid] = info
        return ready

    def local_response(self, tid, info, rng, head=False):
        size = info.size
        headers = {"Content-Type": info.mime, "Accept-Ranges": "bytes", "ETag": f'"{info.sha256}"'}
        start, end, status = 0, size - 1, 200
        match = re.fullmatch(r"bytes=([0-9]{0,20})-([0-9]{0,20})", rng.strip(), re.I) if rng and not head else None
        if match and any(match.groups()):
            a, b = match.groups()
            start = int(a) if a else max(0, size - int(b))
            if a and b:
                end = min(end, int(b))
            if start > end:
                return http.Response.make(416, b"", {**headers, "Content-Range": f"bytes */{size}"})
            status = 206
            headers["Content-Range"] = f"bytes {start}-{end}/{size}"
        if head:
            response = http.Response.make(200, b"", headers)
            response.headers["Content-Length"] = str(size)
            return response
        with info.path(self.media.cache.directory, tid).open("rb") as f:
            f.seek(start)
            data = f.read(end - start + 1)
        if len(data) != end - start + 1:
            raise OSError("неполный файл")
        return http.Response.make(status, data, headers)

    async def response(self, flow: http.HTTPFlow):
        host = flow.request.host
        if flow.metadata.get("fkc_own") or not YANDEX_RE.search(host):
            return

        path = flow.request.path.split("?")[0]
        ctype = flow.response.headers.get("Content-Type", "")
        self.log({"method": flow.request.method, "host": host, "path": path,
                  "status": flow.response.status_code, "ctype": ctype,
                  "size": len(flow.response.raw_content or b""),
                  "ua": flow.request.headers.get("User-Agent", "")[:80]})

        if REPORT_RE.search(path):  # отчёты о прослушивании: сколько секунд реально играло
            self.dump(flow, "report", flow.request.get_text(strict=False) or "")
            return
        text = (flow.response.get_text(strict=False) or "") if "json" in ctype.lower() else ""
        try:
            body = json.loads(text) if text else None
        except ValueError:
            body = None
        m = ARTIST_PATH.match(path)
        art = m.group(1) if m and self.artist_known(m.group(1)) else None
        # Блок альбомов пустого исполнителя приходит как 404 без JSON, его собираем сами.
        if body is None and not (art and path.endswith("/blocks/artist-albums")):
            return

        notes = []
        synthesized = False
        params = self.params_of(flow)

        if path.startswith("/search/instant") and body is not None:
            self.dump(flow, "search", f"{flow.request.query.get('text', '')}\n{text}")
            if str(params.get("page", "0")) == "0":
                added = await self.search_inject(body, params.get("text", ""))
                if added:
                    notes.append(f"в поиск добавлено: {added}")

        if FILEINFO_RE.search(path):
            self.dump(flow, "orig", text)
            body, changed, synth = await self.handle_file_info(path, params, body)
            synthesized |= synth
            if changed:
                notes.append(f"file-info {changed}")

        m = ALBUM_PATH.match(path)
        if m and self.meta.album_has_meta(m.group(1)):
            res = body.get("result") if isinstance(body, dict) else None
            if not isinstance(res, dict) or res.get("error"):
                self.dump(flow, "orig", text)
                if m.group(2):
                    meta = self.meta
                    volumes = meta.albums[m.group(1)].get("volumes") or []
                    dtos = await self.track_dtos(norm_id(x) for vol in volumes for x in vol)
                    album = meta.album_full(m.group(1), dtos.get)
                else:
                    album = self.meta.album_brief(m.group(1))
                body = {"invocationInfo": (body or {}).get("invocationInfo", {}), "result": album}
                synthesized = True
                notes.append(f"альбом {m.group(1)} собран из базы")

        m = TRACKS_PATH.match(path)
        if m and not FILEINFO_RE.search(path):
            ids = [norm_id(m.group(1))] if m.group(1) else self.ids_param(params, "track-ids", "trackIds")
            if any(is_custom(i) for i in ids) and (not isinstance(body, dict) or "error" in body
                                                   or not isinstance(body.get("result"), list)):
                dtos = await self.track_dtos(ids)
                result = [copy.deepcopy(dtos[i]) for i in ids]
                body = {"invocationInfo": (body or {}).get("invocationInfo", {}),
                        "result": [x for x in result if x]}
                synthesized = True
                notes.append(f"треки {ids} собраны из базы")

        if art:
            self.dump(flow, "artist-orig", text)
            if "/skeletons/" in path:
                added = self.meta.ensure_artist_blocks(body, art)
                if added:
                    notes.append(f"на страницу {art} добавлены блоки {added}")
            if path.endswith("/blocks/artist-albums"):
                if not isinstance(body, dict) or not body.get("items"):
                    body = self.meta.albums_block(art, self.block_tpl)
                    synthesized = True
                    notes.append(f"блок альбомов {art} собран из базы")
                else:
                    ins = self.meta.insert_artist_albums(body, art)
                    if ins:
                        notes.append(f"в профиль {art} вставлены альбомы {ins}")
            elif fkc_meta.ARTIST_ALBUM_LISTS.match(path):
                ins = self.meta.insert_artist_albums(body, art)
                if ins:
                    notes.append(f"в профиль {art} вставлены альбомы {ins}")
            if re.fullmatch(r"/artists/\d+/tracks/?", path) and isinstance(body, dict):
                res = body.setdefault("result", {})
                if isinstance(res, dict) and not res.get("tracks"):
                    dtos = await self.artist_tracks(art)
                    if dtos:
                        res["tracks"] = dtos
                        res["pager"] = {"page": 0, "perPage": len(dtos), "total": len(dtos)}
                        notes.append(f"треки исполнителя {art} из базы: {len(dtos)}")
            if path.endswith("/brief-info") and isinstance(body, dict):
                res = body.get("result") or {}
                if isinstance(res, dict) and not res.get("popularTracks"):
                    dtos = (await self.artist_tracks(art))[:10]
                    if dtos:
                        res["popularTracks"] = dtos
                        notes.append(f"популярные треки {art} из базы: {len(dtos)}")

        has_audio = lambda t: t in self.repl  # noqa: E731
        stats = self.meta.walk(body, has_audio)
        if stats["tracks"]:
            notes.append(f"отмечено треков: {stats['tracks']}")
        if stats["albums"]:
            notes.append(f"оживлено альбомов: {stats['albums']}")
        missed = self.meta.unmarked(body, has_audio) if DEBUG else None
        if missed:  # трек из базы встретился в форме, которую walk не узнал
            self.log({"event": "unmarked", "path": path, "items": missed[:5]})
            self.dump(flow, "unmarked", json.dumps(body, ensure_ascii=False))

        if notes or synthesized:
            flow.response.text = json.dumps(body, ensure_ascii=False)
            if is_web_client(flow.request.headers):
                flow.response.text = flow.response.text.replace(FKC_HOST + FKC_PREFIX, WEB_HOST + FKC_PREFIX)
            if synthesized:
                flow.response.status_code = 200
                flow.response.headers["Content-Type"] = "application/json;charset=utf-8"
            if FILEINFO_RE.search(path) or synthesized or ARTIST_PATH.match(path):
                self.dump(flow, "patched", flow.response.text)
            ctx.log.info(f"[fkc] *** {path}: {'; '.join(notes)}")
            self.log({"event": "patched", "path": path, "notes": notes})

    def artist_known(self, aid):
        if aid in self.artist_cache:
            return True
        known = bool(self.meta.artist_albums.get(aid) or self.meta.artist_track_ids(aid))
        if known:
            self.artist_cache.add(aid)
        return known

    async def artist_tracks(self, aid):
        ids = [t for t in self.meta.artist_track_ids(aid) if t in self.repl]
        dtos = await self.track_dtos(ids)
        return [dtos[t] for t in ids if dtos[t]]

    def fetch_public_artist(self, aid):
        req = urllib.request.Request(f"https://api.music.yandex.net/artists/{aid}/brief-info",
                                     headers={"User-Agent": UA})
        with urllib.request.urlopen(req, timeout=15) as r:
            return json.loads(r.read())["result"]["artist"]

    async def search_inject(self, body, text):
        res = body.get("result") if isinstance(body, dict) else None
        if not isinstance(res, dict) or not isinstance(res.get("results"), list):
            return []
        artists, albums, tracks = self.meta.search_matches(text)
        present = {(r.get("type"), norm_id(r.get(r.get("type")))) for r in res["results"] if isinstance(r, dict)}
        items = []
        for aid, _name in artists:
            if ("artist", aid) in present:
                continue
            try:
                a = await asyncio.to_thread(self.fetch_public_artist, aid)
            except Exception:
                continue
            a["available"] = True
            a["counts"] = {**(a.get("counts") or {}), "tracks": len(self.meta.artist_track_ids(aid)),
                           "directAlbums": len(self.meta.artist_albums.get(aid) or [])}
            items.append({"type": "artist", "artist": a})
        for al in albums:
            if ("album", al) not in present:
                items.append({"type": "album", "album": self.meta.album_brief(al)})
        for t in tracks:
            if ("track", t) not in present and t in self.repl:
                dto = await self.track_dto(t)
                if dto:
                    items.append({"type": "track", "track": dto})
        res["results"][0:0] = items
        return [f"{i['type']}:{norm_id(i[i['type']])}" for i in items]

    @staticmethod
    def params_of(flow):
        params = {k: flow.request.query.get_all(k)[-1] for k in flow.request.query.keys()}
        if flow.request.method == "POST":
            ctype = flow.request.headers.get("Content-Type", "")
            if "x-www-form-urlencoded" in ctype:
                for k, v in parse_qs(flow.request.get_text(strict=False) or "").items():
                    params[k] = v[-1]
        return params

    @staticmethod
    def ids_param(params, *names):
        for n in names:
            if params.get(n):
                return [norm_id(x) for x in params[n].split(",") if x.strip()]
        return []

    def fetch_public_track(self, tid):
        req = urllib.request.Request(f"https://api.music.yandex.net/tracks/{tid}",
                                     headers={"User-Agent": UA})
        with urllib.request.urlopen(req, timeout=15) as r:
            res = json.loads(r.read())["result"]
        if not isinstance(res, list) or (res and not isinstance(res[0], dict)):
            raise ValueError("неверный ответ /tracks")
        return res[0] if res else None

    async def track_dtos(self, ids):
        unique = list(dict.fromkeys(ids))
        results = await asyncio.gather(*(self.track_dto(t) for t in unique))
        return dict(zip(unique, results))

    async def track_dto(self, tid):
        if is_custom(tid):
            return self.meta.custom_track_dto(tid) if tid in self.repl else None
        expires, dto = self.public_tracks.get(tid, (0, None))
        if time.monotonic() >= expires:
            if tid not in self.pending_tracks:
                task = asyncio.create_task(self.load_track(tid))
                self.pending_tracks[tid] = task
                task.add_done_callback(lambda _: self.pending_tracks.pop(tid, None))
            dto = await asyncio.shield(self.pending_tracks[tid])
        elif tid in self.public_tracks:
            self.public_tracks.move_to_end(tid)
        return copy.deepcopy(dto)

    async def load_track(self, tid):
        async with self.track_limit:
            dto = None
            try:
                dto = await asyncio.to_thread(self.fetch_public_track, tid)
                ttl = 86400 if dto else 1800
            except urllib.error.HTTPError as error:
                if error.code == 429:
                    ttl = retry_after(error.headers.get("Retry-After") if error.headers else None)
                elif error.code == 404:
                    ttl = 1800
                else:
                    ttl = 60 if error.code >= 500 else 30
            except (OSError, HTTPException, ValueError, KeyError, TypeError):
                ttl = 30
            self.public_tracks[tid] = (time.monotonic() + ttl, dto)
            self.public_tracks.move_to_end(tid)
            if len(self.public_tracks) > TRACK_CACHE_LIMIT:
                self.public_tracks.popitem(last=False)
            return dto

    async def handle_file_info(self, path, params, body):
        """Возвращает (body, изменённые треки, собран ли ответ целиком)."""
        m = re.search(r"/tracks/([\d:]+)/download-info", path)
        if m:
            tid = norm_id(m.group(1))
            info = (await self.prepared([tid], media.SINGLE)).get(tid)
            if info:
                invocation = body.get("invocationInfo", {}) if isinstance(body, dict) else {}
                body = {"invocationInfo": invocation, "result": [{
                    "codec": info.codec, "gain": False, "preview": False, "direct": False,
                    "bitrateInKbps": info.bitrate,
                    "downloadInfoUrl": f"https://{FKC_HOST}{FKC_PREFIX}dlinfo/{info.sha256}/{tid}",
                }]}
                return body, [tid], True
            return body, [], False

        requested = list(dict.fromkeys(self.ids_param(params, "trackIds", "trackId", "track-ids")))
        entries = list(self.file_info_nodes(body))
        wanted = dict.fromkeys([*requested, *(tid for tid, _ in entries)])
        ready = await self.prepared(wanted, media.BATCH if path.endswith("/batch") else media.SINGLE)
        # Не подменяем оригинальный ответ догадкой о кодеке, если файл ещё не готов.
        changed = []
        for tid, node in entries:
            if tid in ready:
                node.pop("key", None)
                node.update(self.audio_fields(tid, ready[tid]))
                node.setdefault("quality", "nq")
                changed.append(tid)
        missing = [t for t in requested if t in ready and t not in changed]
        if not missing:
            return body, changed, False
        infos = [{"quality": "nq", **self.audio_fields(t, ready[t])} for t in missing]
        if path.endswith("/batch"):
            if not isinstance(body, dict) or not isinstance(body.get("fileInfos"), list):
                body = {"fileInfos": []}
            body["fileInfos"].extend(infos)
        else:
            body = infos[0]
        return body, changed + missing, True

    @staticmethod
    def audio_path(tid, info):
        return f"{FKC_PREFIX}mp3/{info.sha256}/{tid}.{info.extension}"

    @staticmethod
    def audio_fields(tid, info):
        url = f"https://{FKC_HOST}{FkcProxy.audio_path(tid, info)}"
        return {"trackId": tid, "realId": tid, "codec": info.codec, "bitrate": info.bitrate,
                "size": info.size, "transport": "raw", "gain": False, "urls": [url], "url": url}

    def file_info_nodes(self, node):
        if isinstance(node, dict):
            tid = norm_id(node.get("trackId") or node.get("realId"))
            if tid in self.repl and any(k in node for k in ("url", "urls", "transport", "codec")):
                yield tid, node
                return
            for v in node.values():
                yield from self.file_info_nodes(v)
        elif isinstance(node, list):
            for v in node:
                yield from self.file_info_nodes(v)


addons = [FkcProxy()]
