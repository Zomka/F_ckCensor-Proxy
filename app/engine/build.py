"""Собирает движок в engine.zip: python app/engine/build.py <папка для результата>."""
import shutil
import sys
from pathlib import Path

import PyInstaller.__main__

ROOT = Path(__file__).resolve().parents[2]
ADDON = ("fkc_proxy.py", "fkc_meta.py", "fkc_audio.py", "fkc_catalog.py", "fkc_media.py")

out = Path(sys.argv[1]).resolve()
args = [str(ROOT / "app" / "engine" / "engine_main.py"), "--name", "fkc-engine", "--onedir", "--console", "--noconfirm",
        "--distpath", str(out / "dist"), "--workpath", str(out / "work"), "--specpath", str(out)]
for name in ADDON:
    args += ["--add-data", f"{ROOT / name};."]
# Аддон грузится из исходника, поэтому его импорты PyInstaller сам не видит.
for module in ("asyncio", "cryptography.hazmat.primitives.serialization.pkcs12", "dataclasses", "email.utils",
               "hashlib", "ipaddress", "json", "logging", "shutil", "socket", "tempfile",
               "urllib.error", "urllib.parse", "urllib.request"):
    args += ["--hidden-import", module]
args += ["--collect-submodules", "mutagen", "--collect-all", "imageio_ffmpeg"]
PyInstaller.__main__.run(args)
print(shutil.make_archive(str(out / "engine"), "zip", out / "dist" / "fkc-engine"))
