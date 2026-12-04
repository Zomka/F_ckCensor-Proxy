"""Точка входа движка в сборке для Windows: mitmdump с аддоном F_ckCensor."""
import sys
from pathlib import Path

from mitmproxy.tools.main import mitmdump

if __name__ == "__main__":
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)
    mitmdump(["-s", str(Path(sys._MEIPASS) / "fkc_proxy.py"), *sys.argv[1:]])
