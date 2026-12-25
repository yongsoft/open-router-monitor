#!/usr/bin/env python3
from __future__ import annotations

import argparse
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import settings

DEFAULT_URL = "https://raw.githubusercontent.com/nmap/nmap/master/nmap-mac-prefixes"


def update_oui(url: str, force: bool = False) -> Path:
    target = settings.OUI_PATH
    if target.exists() and target.stat().st_size > 100_000 and not force:
        print(f"OUI database already exists: {target} ({target.stat().st_size} bytes)")
        return target
    target.parent.mkdir(parents=True, exist_ok=True)
    print(f"Downloading OUI database from {url} ...")
    request = urllib.request.Request(url, headers={"User-Agent": "RouterMonitor/1.0"})
    tmp = target.with_suffix(".tmp")
    with urllib.request.urlopen(request, timeout=120) as response, tmp.open("wb") as fh:
        while True:
            chunk = response.read(65536)
            if not chunk:
                break
            fh.write(chunk)
    tmp.replace(target)
    print(f"Saved {target} ({target.stat().st_size} bytes)")
    return target


def main() -> None:
    parser = argparse.ArgumentParser(description="Download or update the MAC OUI vendor database")
    parser.add_argument("--url", default=DEFAULT_URL)
    parser.add_argument("--force", action="store_true")
    args = parser.parse_args()
    update_oui(args.url, force=args.force)


if __name__ == "__main__":
    main()
