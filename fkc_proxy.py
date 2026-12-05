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
import json
import os
import re
import sys
import time
import urllib.request
from pathlib import Path
from urllib.parse import parse_qs

import imageio_ffmpeg
from mitmproxy import ctx, http, tls

sys.path.insert(0, str(Path(__file__).resolve().parent))
import fkc_audio  # noqa: E402
import fkc_meta  # noqa: E402
from fkc_meta import ALBUM_PATH, ARTIST_PATH, TRACKS_PATH, is_custom  # noqa: E402

FFMPEG = imageio_ffmpeg.get_ffmpeg_exe()
DEBUG = os.environ.get("FKC_DEBUG") == "1"
UA = "fkc-proxy"
REFRESH_SECONDS = int(os.environ.get("FKC_REFRESH_SECONDS") or 600)
LIST_URL = "https://raw.githubusercontent.com/fcensor-data/FkCensorData/main/list_v2.json"
# Приложение для Windows задаёт отдельную папку, чтобы кэш переживал обновления.
DATA = Path(os.environ.get("FKC_DATA_DIR") or Path(__file__).resolve().parent)
LOG_DIR = DATA / "logs"
BODY_DIR = LOG_DIR / "bodies"
CACHE = DATA / "list_v2.json"

# Адреса, которые прокси обслуживает сам. Хост реальный, чтобы клиент
# не упёрся в DNS; путь с префиксом /__fkc/ на GitHub не существует.
FKC_HOST = "raw.githubusercontent.com"
FKC_PREFIX = "/__fkc/"
# CSP веб-страницы и настольного приложения не пускает аудио с GitHub, а *.yandex.net пускает.
WEB_HOST = "api.music.yandex.net"
MP3_RE = re.compile(r"/__fkc/mp3/(\d+)(?:\.\w+)?$")
DLINFO_RE = re.compile(r"^/__fkc/dlinfo/(\d+)")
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


def fetch_list():
    req = urllib.request.Request(LIST_URL, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=60) as r:
        raw = r.read()
    data = json.loads(raw)
    CACHE.write_bytes(raw)
    return data


def load_list():
    try:
        return fetch_list()
    except Exception as e:
        ctx.log.warn(f"[fkc] база не загрузилась ({e}), беру {CACHE.name}")
        return json.loads(CACHE.read_text(encoding="utf-8"))


TEMPLATE_ALBUM = "6554919"  # любой обычный альбом: по нему собираются альбомы и треки из базы
TEMPLATE_CACHE = DATA / "template_album.json"


def load_template():
    try:
        req = urllib.request.Request(f"https://api.music.yandex.net/albums/{TEMPLATE_ALBUM}/with-tracks",
                                     headers={"User-Agent": UA})
        with urllib.request.urlopen(req, timeout=30) as r:
            raw = r.read()
        result = json.loads(raw)["result"]
        TEMPLATE_CACHE.write_bytes(raw)
        return result
    except Exception as e:
        ctx.log.warn(f"[fkc] шаблон альбома не загрузился ({e}), беру {TEMPLATE_CACHE.name}")
        return json.loads(TEMPLATE_CACHE.read_text(encoding="utf-8"))["result"]


BLOCK_CACHE = DATA / "template_block.json"


def load_block_template():
    """Шаблон album_item для удалённых альбомов в блоке альбомов исполнителя."""
    try:
        req = urllib.request.Request("https://api.music.yandex.net/artists/218095/blocks/artist-albums",
                                     headers={"User-Agent": UA})
        with urllib.request.urlopen(req, timeout=30) as r:
            raw = r.read()
        item = json.loads(raw)["items"][0]
        BLOCK_CACHE.write_bytes(raw)
        return item
    except Exception as e:
        ctx.log.warn(f"[fkc] шаблон блока не загрузился ({e}), беру {BLOCK_CACHE.name}")
        return json.loads(BLOCK_CACHE.read_text(encoding="utf-8"))["items"][0]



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


class FkcProxy:
    def __init__(self):
        self.repl = {}
        self.sizes = {}
        self.fetching = {}
        self.formats = {}
        self.n = 0
        self.phones = set()

    def load(self, loader):
        CACHE_DIR.mkdir(parents=True, exist_ok=True)
        if DEBUG:
            BODY_DIR.mkdir(parents=True, exist_ok=True)

    def running(self):
        self.template = load_template()
        self.block_tpl = load_block_template()
        self.public_tracks = {}
        self.use_list(load_list())
        self.refresher = asyncio.get_running_loop().create_task(self.refresh_list())
        try:
            ensure_cert_files(Path(ctx.options.confdir).expanduser())
        except (OSError, ValueError) as e:
            ctx.log.warn(f"[fkc] не создались файлы сертификата: {e}")
        self.print_phone_hint()

    def use_list(self, data):
        meta = fkc_meta.Meta(data)
        meta.set_template(self.template)
        self.data, self.meta, self.repl = data, meta, build_replacements(data)
        self.artist_cache = {}
        ctx.log.info(f"[fkc] в базе {len(self.repl)} аудиозамен, {len(self.meta.albums)} альбомов")

    async def refresh_list(self):
        """Автор пополняет базу, а прокси на сервере работает неделями."""
        while True:
            await asyncio.sleep(REFRESH_SECONDS)
            try:
                data = await asyncio.to_thread(fetch_list)
                if data != self.data:
                    self.use_list(data)
            except Exception as e:
                ctx.log.warn(f"[fkc] база не обновилась ({e}), работаю с прежней")

    def done(self):
        if getattr(self, "refresher", None):
            self.refresher.cancel()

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
            flow.response = http.Response.make(200, cert.read_bytes(), {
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
            to_github(flow, httpsify(cover))
            return

        m = DLINFO_RE.search(path)
        if m:  # старый API: XML с host/path, клиент сам соберёт /get-mp3/<md5>/<ts><path>
            tid = m.group(1)
            xml = (
                '<?xml version="1.0" encoding="utf-8"?>\n<download-info>'
                f"<host>{flow.request.host}</host><path>/__fkc/mp3/{tid}.mp3</path>"
                "<ts>0</ts><region>-1</region><s>fkc</s></download-info>"
            )
            flow.response = http.Response.make(200, xml, {"Content-Type": "text/xml; charset=utf-8"})
            ctx.log.info(f"[fkc] отдал download-info XML для {tid}")
            self.log({"event": "serve_dlinfo", "track": tid})
            return

        m = MP3_RE.search(path)
        if m:
            tid = m.group(1)
            real = self.repl.get(tid)
            if not real:
                flow.response = http.Response.make(404, b"not in base")
                return
            rng = flow.request.headers.get("Range", "")
            task = self.ensure_fetch(tid)
            if not self.cached(tid) and task:
                try:  # ждём подготовленный файл: сырой с GitHub плеер может не принять
                    await asyncio.wait_for(asyncio.shield(task), 30)
                except Exception:
                    pass
            if self.cached(tid):
                flow.response = self.local_response(tid, rng)
                flow.response.headers.update(cors)
                self.log({"event": "serve_mp3_local", "track": tid, "range": rng,
                          "status": flow.response.status_code, "bytes": len(flow.response.raw_content)})
                ctx.log.info(f"[fkc] <<< MP3 {tid} из кэша: {rng or 'весь'} → HTTP {flow.response.status_code}")
                return
            self.ensure_fetch(tid)
            flow.metadata["fkc_track"] = tid
            to_github(flow, real)
            ctx.log.info(f"[fkc] >>> MP3 {tid} с GitHub потоком (Range: {rng or '-'})")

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
        if flow.metadata.get("fkc_track"):
            flow.response.stream = True  # отдаём телефону по мере загрузки
            flow.response.headers["Content-Type"] = "audio/mpeg"
        flow.response.headers.update(flow.metadata.get("fkc_cors") or {})

    def cache_path(self, tid):
        return CACHE_DIR / f"{tid}.audio"

    def cached(self, tid):
        return self.audio_info(tid) is not None

    def audio_info(self, tid):
        """Сведения о файле в кэше, если он скачан по нынешней ссылке из базы."""
        path = self.cache_path(tid)
        if not path.exists():
            return None
        if tid not in self.formats:
            self.formats[tid] = fkc_audio.load_info(path)
        info = self.formats[tid]
        return info if info and info.get("src") == self.repl.get(tid) else None

    def download(self, tid):
        url = self.repl[tid]
        req = urllib.request.Request(url, headers={"User-Agent": UA})
        with urllib.request.urlopen(req, timeout=60) as r:
            raw = r.read()
        data, info = fkc_audio.prepare(raw, FFMPEG)
        info["cut"], info["src"] = len(raw) - len(data), url
        fkc_audio.save(self.cache_path(tid), data, info)
        self.formats[tid] = info
        return info

    def ensure_fetch(self, tid):
        if self.cached(tid) or tid in self.fetching:
            return self.fetching.get(tid)

        async def run():
            t0 = time.time()
            try:
                info = await asyncio.to_thread(self.download, tid)
                ctx.log.info(f"[fkc] аудио {tid} в кэше за {time.time() - t0:.1f} с: {info}")
                self.log({"event": "prepared", "track": tid, **info})
            except Exception as e:
                ctx.log.warn(f"[fkc] MP3 {tid} не скачался: {e}")
            finally:
                self.fetching.pop(tid, None)

        self.fetching[tid] = asyncio.ensure_future(run())
        return self.fetching[tid]

    def local_response(self, tid, rng):
        data = self.cache_path(tid).read_bytes()
        size = len(data)
        headers = {"Content-Type": (self.audio_info(tid) or {}).get("mime", "audio/mpeg"),
                   "Accept-Ranges": "bytes"}
        m = re.fullmatch(r"bytes=(\d*)-(\d*)", rng.strip()) if rng else None
        if not m or (m.group(1) == "" and m.group(2) == ""):
            return http.Response.make(200, data, headers)
        a, b = m.groups()
        if a == "":
            start, end = max(0, size - int(b)), size - 1
        else:
            start, end = int(a), (int(b) if b else size - 1)
        end = min(end, size - 1)
        if start >= size or start > end:
            return http.Response.make(416, b"", {**headers, "Content-Range": f"bytes */{size}"})
        headers["Content-Range"] = f"bytes {start}-{end}/{size}"
        return http.Response.make(206, data[start:end + 1], headers)

    async def response(self, flow: http.HTTPFlow):
        host = flow.request.host
        tid = flow.metadata.get("fkc_track")
        if tid:
            self.log({"event": "serve_mp3_stream", "track": tid, "status": flow.response.status_code})
            return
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
        text = flow.response.get_text(strict=False) or ""
        try:
            body = json.loads(text) if "json" in ctype else None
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
                    dtos = {}
                    for vol in self.meta.albums[m.group(1)].get("volumes") or []:
                        for x in vol:
                            dtos[norm_id(x)] = await self.track_dto(norm_id(x))
                    album = self.meta.album_full(m.group(1), dtos.get)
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
                result = [await self.track_dto(i) for i in ids]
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
        if aid not in self.artist_cache:
            self.artist_cache[aid] = bool(self.meta.artist_albums.get(aid) or self.meta.artist_track_ids(aid))
        return self.artist_cache[aid]

    async def artist_tracks(self, aid):
        out = []
        for tid in self.meta.artist_track_ids(aid):
            if tid in self.repl:
                dto = await self.track_dto(tid)
                if dto:
                    out.append(dto)
        return out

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
            res = json.loads(r.read()).get("result") or []
        return res[0] if res else None

    async def track_dto(self, tid):
        if is_custom(tid):
            return self.meta.custom_track_dto(tid) if tid in self.repl else None
        if tid not in self.public_tracks:
            try:
                self.public_tracks[tid] = await asyncio.to_thread(self.fetch_public_track, tid)
            except Exception:
                self.public_tracks[tid] = None
        dto = self.public_tracks[tid]
        return json.loads(json.dumps(dto)) if dto else None

    async def handle_file_info(self, path, params, body):
        """Возвращает (body, изменённые треки, собран ли ответ целиком)."""
        m = re.search(r"/tracks/([\d:]+)/download-info", path)
        if m:
            tid = norm_id(m.group(1))
            if tid in self.repl:
                body = {"invocationInfo": (body or {}).get("invocationInfo", {}), "result": [{
                    "codec": "mp3", "gain": False, "preview": False, "direct": False,
                    "bitrateInKbps": 320,
                    "downloadInfoUrl": f"https://{FKC_HOST}{FKC_PREFIX}dlinfo/{tid}",
                }]}
                return body, [tid], True
            return body, [], False

        requested = self.ids_param(params, "trackIds", "trackId", "track-ids")
        wanted = set(self.find_tracks(body)) | {t for t in requested if t in self.repl}
        tasks = [t for t in (self.ensure_fetch(tid) for tid in wanted) if t]
        if tasks:
            # Кодек, битрейт и размер берутся из готового файла; FLAC и OGG перекодируются несколько секунд.
            await asyncio.wait([asyncio.shield(t) for t in tasks], timeout=12)
        for tid in wanted:
            if self.cached(tid):
                self.sizes[tid] = self.cache_path(tid).stat().st_size

        changed = self.patch_file_info(body)
        missing = [t for t in requested if t in self.repl and t not in changed]
        if not missing:
            return body, changed, False
        # Яндекс не знает трек (удалён или есть только в базе), ответ собираем сами.
        infos = [self.file_info_entry(t) for t in missing]
        if path.endswith("/batch"):
            if not isinstance(body, dict) or not isinstance(body.get("fileInfos"), list):
                body = {"fileInfos": []}
            body["fileInfos"].extend(infos)
        else:
            body = infos[0]
        return body, changed + missing, True

    def audio_fields(self, tid):
        info = self.audio_info(tid) or {"codec": "mp3", "bitrate": 320}
        ext = "m4a" if info["codec"] == "aac-mp4" else "mp3"
        url = f"https://{FKC_HOST}{FKC_PREFIX}mp3/{tid}.{ext}"
        return {"trackId": tid, "realId": tid, "codec": info["codec"], "bitrate": info.get("bitrate") or 320,
                "transport": "raw", "gain": False, "urls": [url], "url": url}

    def file_info_entry(self, tid):
        e = {"quality": "nq", **self.audio_fields(tid)}
        if self.sizes.get(tid):
            e["size"] = self.sizes[tid]
        return e

    def find_tracks(self, node):
        if isinstance(node, dict):
            tid = norm_id(node.get("trackId") or node.get("realId"))
            if tid in self.repl and any(k in node for k in ("url", "urls", "transport", "codec")):
                yield tid
                return
            for v in node.values():
                yield from self.find_tracks(v)
        elif isinstance(node, list):
            for v in node:
                yield from self.find_tracks(v)

    def patch_file_info(self, node, changed=None):
        """Ищет объекты вида downloadInfo {trackId, url|urls, transport, codec...}."""
        if changed is None:
            changed = []
        if isinstance(node, dict):
            tid = norm_id(node.get("trackId") or node.get("realId"))
            if tid in self.repl and any(k in node for k in ("url", "urls", "transport", "codec")):
                node.pop("key", None)
                node.update(self.audio_fields(tid))
                size = self.sizes.get(tid)
                if size:
                    node["size"] = size
                else:
                    node.pop("size", None)
                node.setdefault("quality", "nq")
                changed.append(tid)
                return changed
            for v in node.values():
                self.patch_file_info(v, changed)
        elif isinstance(node, list):
            for v in node:
                self.patch_file_info(v, changed)
        return changed


addons = [FkcProxy()]
