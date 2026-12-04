"""Метаданные базы F_ckCensor для прокси: подмена объектов API Яндекс Музыки.

Логика повторяет фрагменты оригинального renderer (src/original/renderer.js):
isTrackDto/isAlbumDto, applyTrack, albumSpoof/reviveAlbum, customTrackDto.
Альбомы и треки, которых нет у Яндекса, собираются по шаблону настоящего ответа
API (set_template): мобильный клиент строго проверяет поля и их типы.
Чистые функции без mitmproxy, чтобы их можно было проверить отдельно.
"""
import copy
import re

FKC_HOST = "raw.githubusercontent.com"
MARK = " (*)"
RKN_DISCLAIMER = "65256e7f0ec8594f3459e3fa"
CUSTOM_BASE = 600000000000000
CUSTOM_LIMIT = 1000000

ALBUM_PATH = re.compile(r"^/albums/(\d+)(/with-tracks)?/?$")
ARTIST_PATH = re.compile(r"^/artists/(\d+)(/|$)")
TRACKS_PATH = re.compile(r"^/tracks(?:/([\d:]+))?/?$")
# ответы со списками альбомов исполнителя (в /artists/{id}/tracks альбомы: внутри треков, туда нельзя)
ARTIST_ALBUM_LISTS = re.compile(r"^/artists/\d+/(direct-albums|safe-direct-albums|brief-info|blocks/artist-albums)/?$")


def norm_id(x):
    if isinstance(x, dict):
        x = x.get("id")
    return str(x).split(":")[0] if x is not None else ""


def is_custom(tid):
    try:
        n = int(norm_id(tid))
    except ValueError:
        return False
    return CUSTOM_BASE <= n < CUSTOM_BASE + 2 * CUSTOM_LIMIT


def without_meta(o):
    return {k: v for k, v in (o or {}).items() if k != "__fckCensor"}


def is_track_dto(o):
    return "title" in o and (isinstance(o.get("albums"), list) or "durationMs" in o
                             or "trackSource" in o or "storageDir" in o)


def is_album_dto(o):
    return "title" in o and ("trackCount" in o or "volumes" in o or "albumType" in o or "metaType" in o)


def fkc_mp3_url(tid):
    return f"https://{FKC_HOST}/__fkc/mp3/{tid}.mp3"


def fkc_cover_uri(aid):
    # без схемы и с %%: как coverUri Яндекса; клиент подставит размер, прокси его проигнорирует
    return f"{FKC_HOST}/__fkc/cover/{aid}/%%"


def marked(title):
    title = title or "Без названия"
    return title if title.endswith(MARK) else title + MARK


class Meta:
    def __init__(self, data):
        self.tracks, self.albums, self.artists = {}, {}, {}
        self.durations, self.track_albums = {}, {}
        self.tpl_album = self.tpl_track = None
        for src in data.get("sources", []):
            for key, dst in (("tracks", self.tracks), ("albums", self.albums), ("artists", self.artists)):
                for k, v in (src.get(key) or {}).items():
                    dst.setdefault(str(k), v)  # первый источник побеждает
            for st in src.get("tracksStorages") or []:
                for item in st.get("trackIds") or []:
                    if isinstance(item, dict) and item.get("durationMs"):
                        self.durations.setdefault(str(item["id"]), item["durationMs"])
                for k, v in (st.get("tracks") or {}).items():
                    if isinstance(v, dict) and v.get("durationMs"):
                        self.durations.setdefault(str(k), v["durationMs"])
        for aid, al in self.albums.items():
            for vol in al.get("volumes") or []:
                for x in vol:
                    self.track_albums.setdefault(norm_id(x), aid)
        # исполнитель → альбомы из базы со своим названием (обычно удалённые)
        self.artist_albums = {}
        for aid, al in self.albums.items():
            if al.get("title"):
                for a in al.get("artists") or []:
                    self.artist_albums.setdefault(str(a.get("id")), []).append(aid)

    def set_template(self, album_with_tracks):
        """album_with_tracks: result настоящего ответа /albums/{id}/with-tracks."""
        tpl = copy.deepcopy(album_with_tracks)
        self.tpl_track = copy.deepcopy(tpl["volumes"][0][0])
        tpl.pop("volumes", None)
        self.tpl_album = tpl

    # ---------- альбомы ----------
    def album_has_meta(self, aid):
        return bool((self.albums.get(str(aid)) or {}).get("title"))

    def track_position(self, aid, tid):
        for v, vol in enumerate((self.albums.get(str(aid)) or {}).get("volumes") or []):
            for i, x in enumerate(vol):
                if norm_id(x) == str(tid):
                    return {"volume": v + 1, "index": i + 1}
        return None

    def _album_fields(self, aid):
        al = without_meta(self.albums.get(str(aid)) or {})
        count = sum(len(v) for v in al.get("volumes") or [])
        rd = al.get("releaseDate")
        year = al.get("year") or (int(rd[:4]) if rd else None)
        cover = fkc_cover_uri(aid) if al.get("coverUri") else ""
        return al, count, rd or (f"{year}-01-01T00:00:00+03:00" if year else None), year, cover

    def artists_of(self, base_artists, tpl_artists):
        """Исполнители из базы ({id, name}) в форме объектов шаблона."""
        tpl_artists = tpl_artists or []
        out = []
        for a in base_artists or []:
            same = next((x for x in tpl_artists if str(x.get("id")) == str(a.get("id"))), None)
            if same:
                out.append(copy.deepcopy(same))
            elif tpl_artists:
                x = copy.deepcopy(tpl_artists[0])
                x.update({"id": a.get("id"), "name": a.get("name", "")})
                x.pop("cover", None)
                x.pop("ogImage", None)
                out.append(x)
            else:
                out.append({"id": a.get("id"), "name": a.get("name", ""), "various": False, "composer": False})
        return out

    def album_brief(self, aid, tpl=None):
        """Альбом в форме объекта API (без volumes)."""
        al, count, rd, year, cover = self._album_fields(aid)
        base = copy.deepcopy(tpl if tpl is not None else self.tpl_album) or {}
        for k in ("version", "contentWarning", "customWave", "trailer", "pager", "duplicates"):
            base.pop(k, None)
        if not base:  # без шаблона: поля старого формата
            base["type"] = "album" if count > 1 else "single"
        base.update({
            "id": int(aid), "title": marked(al.get("title")),
            "metaType": "music", "coverUri": cover, "ogImage": cover, "trackCount": count,
            "artists": self.artists_of(al.get("artists"), base.get("artists")),
            "labels": [], "genre": base.get("genre", ""), "likesCount": 0, "available": True,
            "availableForPremiumUsers": True, "availableForMobile": True, "availablePartially": False,
            "recent": False, "veryImportant": False, "bests": [], "disclaimers": [], "hasTrailer": False,
        })
        if isinstance(base.get("cover"), dict):
            base["cover"] = {**base["cover"], "uri": cover}
        else:
            base["cover"] = {"uri": cover}
        if rd:
            base["releaseDate"] = rd
        if year:
            base["year"] = year
        base.setdefault("sortOrder", "asc")
        return base

    def album_full(self, aid, track_dto):
        """Ответ /albums/{id}/with-tracks; track_dto(tid) даёт объект трека или None."""
        a = self.album_brief(aid)
        if self.tpl_album:
            if "customWave" in self.tpl_album:
                a["customWave"] = {**self.tpl_album["customWave"], "title": a["title"]}
            a["trailer"] = {"available": False}
        a["volumes"] = [[t for t in (track_dto(norm_id(x)) for x in vol) if t]
                        for vol in self.albums[str(aid)].get("volumes") or []]
        a["pager"] = {"page": 0, "perPage": a["trackCount"], "total": a["trackCount"]}
        return a

    def album_item(self, aid, tpl_item):
        """Элемент блока /artists/{id}/blocks/artist-albums: {type: album_item, data: {...}}."""
        al, count, rd, year, cover = self._album_fields(aid)
        item = copy.deepcopy(tpl_item)
        data = item.setdefault("data", {})
        album = data.setdefault("album", {})
        album.pop("contentWarning", None)
        album.update({"id": int(aid), "title": marked(al.get("title"))})
        if rd:
            album["releaseDate"] = rd
        album["cover"] = {**(album.get("cover") or {}), "uri": cover}
        album["contentRestrictions"] = {"available": True, "disclaimers": []}
        data["artists"] = self.artists_of(al.get("artists"), data.get("artists"))
        if year:
            data["releaseDate"] = f"{year}-01-01T12:00:00.000Z"
        return item

    # ---------- треки ----------
    def custom_track_dto(self, tid):
        tid = str(tid)
        t = without_meta(self.tracks.get(tid) or {})
        aid = self.track_albums.get(tid)
        dur = self.durations.get(tid, 0)
        base = copy.deepcopy(self.tpl_track) or {}
        for k in ("version", "contentWarning"):
            base.pop(k, None)
        if "best" in base:
            base["best"] = False
        album = None
        if aid:
            album = self.album_brief(aid, tpl=(base.get("albums") or [None])[0])
            album["trackPosition"] = self.track_position(aid, tid) or {"volume": 1, "index": 1}
        cover = album["coverUri"] if album else ""
        artists = t.get("artists") or (self.albums.get(aid) or {}).get("artists") or []
        base.update({
            "id": tid, "realId": tid, "title": t.get("title", "Без названия"),
            "available": True, "availableForPremiumUsers": True, "availableFullWithoutPermission": True,
            "disclaimers": [], "storageDir": "", "durationMs": dur, "fileSize": 0,
            "artists": self.artists_of(artists, base.get("artists")),
            "albums": [album] if album else [], "coverUri": cover, "ogImage": cover,
            "lyricsAvailable": False,
            "lyricsInfo": {"hasAvailableTextLyrics": False, "hasAvailableSyncLyrics": False},
            "type": "music", "rememberPosition": False, "trackSharingFlag": "COVER_ONLY", "trackSource": "OWN",
            "specialAudioResources": [],
        })
        if self.tpl_track:
            sec = round(dur / 1000, 1)
            base["fade"] = {"inStart": 0.0, "inStop": 0.0, "outStart": sec, "outStop": sec}
        return base

    def apply_track(self, t, has_audio):
        tid = norm_id(t)
        s = without_meta(self.tracks.get(tid) or {})
        if not isinstance(s.get("artists"), list):
            s.pop("artists", None)
        if s or has_audio:
            if s.get("coverUri") and not s.get("ogImage"):
                s["ogImage"] = s["coverUri"]
            if "artists" in s:  # исполнители из базы: в форме объектов ответа
                s["artists"] = self.artists_of(s["artists"], t.get("artists"))
            t.update(s)
        if has_audio:
            t["available"] = True
            t.pop("error", None)
            if isinstance(t.get("disclaimers"), list):
                t["disclaimers"] = [d for d in t["disclaimers"] if RKN_DISCLAIMER not in str(d)]
            if isinstance(t.get("title"), str):
                t["title"] = marked(t["title"])
        # удалённый трек без альбома: альбом из базы, если трек в нём есть
        if not t.get("albums") and tid in self.track_albums:
            aid = self.track_albums[tid]
            if self.album_has_meta(aid):
                a = self.album_brief(aid)
                a["trackPosition"] = self.track_position(aid, tid) or {"volume": 1, "index": 1}
                t["albums"] = [a]
                t.setdefault("coverUri", a["coverUri"])
                t.setdefault("ogImage", a["coverUri"])

    def revive_album(self, a):
        """Заглушка {id, error: not-found} удалённого альбома → полноценный альбом."""
        aid = norm_id(a)
        if a.get("error") and self.album_has_meta(aid):
            a.pop("error", None)
            for k, v in self.album_brief(aid).items():
                if k in ("title", "available") or k not in a:
                    a[k] = v
            return True
        return False

    def walk(self, v, has_audio, depth=0, stats=None):
        """Проходит JSON ответа и правит треки и альбомы. has_audio(tid) → есть ли MP3."""
        stats = stats if stats is not None else {"tracks": 0, "albums": 0}
        if depth > 18 or not isinstance(v, (dict, list)):
            return stats
        if isinstance(v, list):
            for x in v:
                self.walk(x, has_audio, depth + 1, stats)
            return stats
        if "id" in v:
            if is_track_dto(v):
                before = v.get("title")
                self.apply_track(v, has_audio(norm_id(v)))
                stats["tracks"] += before != v.get("title")
            elif set(v) <= {"id", "error", "sortOrder", "pager"} and v.get("error"):
                stats["albums"] += self.revive_album(v)
        for x in list(v.values()):
            if isinstance(x, (dict, list)):
                self.walk(x, has_audio, depth + 1, stats)
        return stats

    def unmarked(self, v, has_audio, out=None, depth=0):
        """Объекты с id трека из базы, оставшиеся без отметки: для диагностики."""
        out = out if out is not None else []
        if depth > 18 or not isinstance(v, (dict, list)):
            return out
        items = v if isinstance(v, list) else list(v.values())
        if isinstance(v, dict):
            tid = norm_id(v.get("id") if "id" in v else v.get("trackId"))
            if tid and has_audio(tid) and not str(v.get("title", "")).endswith(MARK) \
                    and not {"url", "urls", "transport"} & set(v):
                out.append({"id": tid, "keys": sorted(v.keys())[:25]})
        for x in items:
            self.unmarked(x, has_audio, out, depth + 1)
        return out

    # ---------- профиль исполнителя, которого у Яндекса почти не осталось ----------
    def artist_track_ids(self, artist_id):
        """Популярные треки исполнителя из базы, иначе все его треки из базы."""
        aid = str(artist_id)
        pop = ((self.artists.get(aid) or {}).get("__fckCensor") or {}).get("popular")
        if pop:
            return [str(x) for x in pop]
        out = []
        for tid, t in self.tracks.items():
            if any(str(a.get("id")) == aid for a in t.get("artists") or []):
                out.append(tid)
        return out

    def ensure_artist_blocks(self, body, artist_id):
        """В skeleton страницы исполнителя добавляет блоки треков и альбомов, если их нет."""
        aid = str(artist_id)
        added = []

        def block(kind):
            if kind == "ARTIST_POPULAR_TRACKS":
                return {"id": "artist_popular_tracks", "type": kind, "data": {
                    "title": "Популярные треки", "showPolicy": "SHOW_AND_LOAD",
                    "viewAllAction": {"deeplink": f"yandexmusic://artist/{aid}/all/tracks", "weblink": f"/artist/{aid}/tracks"},
                    "source": {"uri": f"/artists/{aid}/tracks", "countWeb": 0, "count": 0}}}
            return {"id": "artist_albums", "type": kind, "data": {
                "title": "Популярные альбомы", "showPolicy": "SHOW_AND_LOAD",
                "viewAllAction": {"deeplink": f"yandexmusic://artist/{aid}/all/albums", "weblink": f"/artist/{aid}/albums"},
                "source": {"uri": f"/artists/{aid}/blocks/artist-albums", "countWeb": 0, "count": 0}}}

        def visit(v, depth=0):
            if depth > 12:
                return
            if isinstance(v, dict):
                blocks = v.get("blocks")
                # вкладка «артист» внутри TABS; у самого skeleton тоже id "artists": его пропускаем
                if isinstance(blocks, list) and v.get("id") == "artists" and depth > 0:
                    types = {b.get("type") for b in blocks if isinstance(b, dict)}
                    if "ARTIST_ALBUMS" not in types and self.artist_albums.get(aid):
                        blocks.insert(0, block("ARTIST_ALBUMS"))
                        added.append("ARTIST_ALBUMS")
                    if "ARTIST_POPULAR_TRACKS" not in types and self.artist_track_ids(aid):
                        blocks.insert(0, block("ARTIST_POPULAR_TRACKS"))
                        added.append("ARTIST_POPULAR_TRACKS")
                for x in v.values():
                    visit(x, depth + 1)
            elif isinstance(v, list):
                for x in v:
                    visit(x, depth + 1)

        visit(body)
        return added

    def albums_block(self, artist_id, tpl_item):
        ids = sorted(self.artist_albums.get(str(artist_id)) or [],
                     key=lambda a: str(self.albums[a].get("releaseDate") or ""), reverse=True)
        return {"items": [self.album_item(a, tpl_item) for a in ids]}

    # ---------- поиск ----------
    @staticmethod
    def norm_text(x):
        return re.sub(r"[^0-9a-zа-я]+", " ", str(x or "").lower().replace("ё", "е")).strip()

    def search_matches(self, text):
        """→ (исполнители [(id, name)], альбомы [aid], треки [tid]) из базы по запросу."""
        q = self.norm_text(text)
        if len(q) < 2:
            return [], [], []
        artists = {}
        for aid in self.artist_albums:
            for al_id in self.artist_albums[aid]:
                for a in self.albums[al_id].get("artists") or []:
                    if str(a.get("id")) == aid:
                        artists[aid] = a.get("name", "")
        found_artists = [(a, n) for a, n in artists.items()
                         if self.norm_text(n) == q or self.norm_text(n).startswith(q + " ") or q.startswith(self.norm_text(n) + " ")]
        def album_match(al):
            title = self.norm_text(al["title"])
            if q in title:
                return True
            for n in (self.norm_text(x.get("name")) for x in al.get("artists") or []):
                # «face»: все альбомы исполнителя; «кровосток река крови»: исполнитель + название
                if n and (q == n or (q.startswith(n + " ") and q[len(n) + 1:] in title)):
                    return True
            return False

        albums = [a for a, al in self.albums.items() if al.get("title") and album_match(al)]
        albums.sort(key=lambda a: str(self.albums[a].get("releaseDate") or ""), reverse=True)
        tracks = [t for t, tr in self.tracks.items() if is_custom(t) and tr.get("title")
                  and q in self.norm_text(tr["title"])]
        return found_artists, albums[:8], tracks[:5]

    # ---------- вставка альбомов в профиль исполнителя ----------
    def insert_artist_albums(self, body, artist_id):
        """Добавляет альбомы исполнителя из базы в списки альбомов ответа."""
        ours = self.artist_albums.get(str(artist_id)) or []
        inserted = []
        if not ours:
            return inserted

        def date_of(x):
            d = x.get("data", {}).get("album", x) if x.get("type") == "album_item" else x
            return str(d.get("releaseDate") or d.get("year") or "")

        def place(lst, item):
            # перед первым более старым, если список от новых к старым; иначе в конец
            for i, x in enumerate(lst):
                if isinstance(x, dict) and date_of(x) and date_of(x) < date_of(item):
                    return i
            return len(lst)

        def visit(v, depth=0):
            if depth > 10 or not isinstance(v, dict) or is_track_dto(v):
                return
            for k, x in list(v.items()):
                if k == "albums" and isinstance(x, list) and all(
                        isinstance(a, dict) and is_album_dto(a) and not is_track_dto(a) for a in x):
                    present = {norm_id(a) for a in x}
                    for aid in ours:
                        if aid not in present:  # пустой список (исполнитель удалён): по общему шаблону
                            item = self.album_brief(aid, tpl=x[0] if x else None)
                            x.insert(place(x, item), item)
                            inserted.append(aid)
                elif k == "items" and isinstance(x, list) and x and all(
                        isinstance(a, dict) and a.get("type") == "album_item" for a in x):
                    present = {norm_id(a.get("data", {}).get("album")) for a in x}
                    for aid in ours:
                        if aid not in present:
                            item = self.album_item(aid, x[0])
                            x.insert(place(x, item), item)
                            inserted.append(aid)
                elif isinstance(x, dict):
                    visit(x, depth + 1)

        visit(body)
        return inserted
