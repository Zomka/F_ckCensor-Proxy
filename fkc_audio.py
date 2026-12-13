"""Подготовка файлов базы для плеера Яндекс Музыки на iOS.

Плеер падает на стадии prepare, если файл не совпадает с кодеком из file-info
или начинается с большого тега ID3. MP3 очищается от тегов, AAC в MP4 отдаётся как есть,
остальное перекодируется в MP3 320 кбит/с.
"""
import subprocess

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
    if b[:3] == b"ID3" and len(b) >= 10:
        size = (b[6] & 0x7F) << 21 | (b[7] & 0x7F) << 14 | (b[8] & 0x7F) << 7 | (b[9] & 0x7F)
        start = 10 + size + (10 if b[5] & 0x10 else 0)  # футер ID3v2.4
    # Нужен кадр, за которым идут ещё два, иначе байты обложки можно принять за заголовок.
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


def to_mp3(path, ffmpeg):
    # FFmpeg может перемотать входной файл (у части MP4 таблица фрагментов в конце).
    p = subprocess.run([ffmpeg, "-nostdin", "-hide_banner", "-loglevel", "error", "-i", str(path), "-vn",
                        "-map_metadata", "-1", "-c:a", "libmp3lame", "-b:a", "320k", "-f", "mp3", "pipe:1"],
                       capture_output=True, timeout=180,
                       creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    if p.returncode != 0 or not p.stdout:
        raise RuntimeError(p.stderr.decode("utf-8", "replace")[:300])
    return strip_mp3(p.stdout)


def prepare(path, ffmpeg, force_mp3=False):
    """→ (данные, кодек, битрейт в кбит/с). Большие FLAC читает сам FFmpeg."""
    from mutagen import MutagenError
    from mutagen.mp3 import MP3
    from mutagen.mp4 import MP4

    with path.open("rb") as f:
        kind = sniff(f.read(10))
    try:
        if kind in ("id3", "mpeg"):
            data = strip_mp3(path.read_bytes())
            if 0 < frame_len(data, 0) <= len(data):
                return data, "mp3", int(MP3(path).info.bitrate // 1000) or 320
        if kind == "mp4" and not force_mp3:
            info = MP4(path).info
            if (info.codec or "").lower().startswith("mp4a"):
                return path.read_bytes(), "aac-mp4", int(info.bitrate // 1000) or 256
    except (MutagenError, ValueError):
        pass  # нестандартный заголовок: пробуем декодировать через FFmpeg
    return to_mp3(path, ffmpeg), "mp3", 320
