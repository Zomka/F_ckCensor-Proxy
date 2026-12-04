"""Подготовка файлов базы для мобильного плеера Яндекс Музыки.

Плеер получает в file-info кодек и битрейт и, судя по отчётам /plays, падает
на стадии prepare, если файл не совпадает с заявленным или начинается с
большого тега ID3 (до 200 КБ с обложкой). Поэтому:
  * MP3: срезаем ID3v2 и мусор до первого MPEG-кадра, ID3v1 в конце;
  * MP4 с AAC: отдаём как aac-mp4;
  * FLAC, OGG и прочее: перекодируем ffmpeg в MP3 320 кбит/с.
"""
import io
import json
import subprocess
from pathlib import Path

BITRATES = {  # MPEG-1 Layer III, кбит/с по индексу
    1: [None, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, None],
    2: [None, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160, None],
}
RATES = {3: [44100, 48000, 32000], 2: [22050, 24000, 16000], 0: [11025, 12000, 8000]}


def sniff(b):
    if b[:4] == b"fLaC":
        return "flac"
    if b[:3] == b"ID3":
        return "id3"
    if len(b) > 8 and b[4:8] == b"ftyp":
        return "mp4"
    if b[:4] == b"OggS":
        return "ogg"
    if len(b) > 1 and b[0] == 0xFF and b[1] & 0xE0 == 0xE0:
        return "mpeg"
    return "unknown"


def frame_len(b, i):
    """Длина MPEG Layer III кадра с заголовком в b[i:], или 0."""
    if i + 4 > len(b) or b[i] != 0xFF or b[i + 1] & 0xE0 != 0xE0:
        return 0
    ver = (b[i + 1] >> 3) & 3   # 3 = MPEG1, 2 = MPEG2, 0 = MPEG2.5
    layer = (b[i + 1] >> 1) & 3  # 1 = Layer III
    br_i, sr_i, pad = b[i + 2] >> 4, (b[i + 2] >> 2) & 3, (b[i + 2] >> 1) & 1
    if ver == 1 or layer != 1 or sr_i == 3:
        return 0
    br = BITRATES[1 if ver == 3 else 2][br_i]
    if not br:
        return 0
    sr = RATES[ver][sr_i]
    return (144 if ver == 3 else 72) * br * 1000 // sr + pad


def strip_mp3(b):
    start = 0
    if b[:3] == b"ID3":
        size = (b[6] & 0x7F) << 21 | (b[7] & 0x7F) << 14 | (b[8] & 0x7F) << 7 | (b[9] & 0x7F)
        start = 10 + size + (10 if b[5] & 0x10 else 0)  # футер ID3v2.4
    # первый кадр, за которым сразу идут ещё два: так не примем обрывок обложки за кадр
    i, limit = start, min(len(b), start + 1024 * 1024)
    while i < limit:
        n = frame_len(b, i)
        if n and frame_len(b, i + n) and frame_len(b, i + n + frame_len(b, i + n)):
            break
        i += 1
    else:
        i = start
    end = len(b) - 128 if len(b) >= 128 and b[-128:-125] == b"TAG" else len(b)
    return b[i:end]


def bitrate_of(data, kind):
    try:
        if kind == "mp3":
            from mutagen.mp3 import MP3
            return int(MP3(io.BytesIO(data)).info.bitrate // 1000)
        from mutagen.mp4 import MP4
        return int(MP4(io.BytesIO(data)).info.bitrate // 1000)
    except Exception:
        return 0


def mp4_codec(data):
    try:
        from mutagen.mp4 import MP4
        return (MP4(io.BytesIO(data)).info.codec or "").lower()
    except Exception:
        return ""


def to_mp3(data, ffmpeg):
    p = subprocess.run([ffmpeg, "-hide_banner", "-loglevel", "error", "-i", "pipe:0", "-vn",
                        "-map_metadata", "-1", "-c:a", "libmp3lame", "-b:a", "320k", "-f", "mp3", "pipe:1"],
                       input=data, capture_output=True, timeout=180)
    if p.returncode != 0 or not p.stdout:
        raise RuntimeError(p.stderr.decode("utf-8", "replace")[:300])
    return strip_mp3(p.stdout)  # ffmpeg пишет Xing-кадр, он остаётся; тег ID3: срезаем


def prepare(raw, ffmpeg):
    """→ (данные, {codec, mime, bitrate, source})"""
    kind = sniff(raw)
    if kind in ("id3", "mpeg"):
        data = strip_mp3(raw)
        if frame_len(data, 0):
            return data, {"codec": "mp3", "mime": "audio/mpeg", "bitrate": bitrate_of(data, "mp3") or 320,
                          "source": kind}
    if kind == "mp4" and mp4_codec(raw).startswith("mp4a"):
        return raw, {"codec": "aac-mp4", "mime": "audio/mp4", "bitrate": bitrate_of(raw, "mp4") or 256,
                     "source": "mp4"}
    data = to_mp3(raw, ffmpeg)
    return data, {"codec": "mp3", "mime": "audio/mpeg", "bitrate": 320, "source": f"{kind}->mp3"}


def save(path: Path, data, info):
    part = path.with_suffix(".part")
    part.write_bytes(data)
    path.with_suffix(".json").write_text(json.dumps(info), encoding="utf-8")
    part.replace(path)


def load_info(path: Path):
    try:
        return json.loads(path.with_suffix(".json").read_text(encoding="utf-8"))
    except Exception:
        return None
