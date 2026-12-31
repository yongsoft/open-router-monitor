#!/usr/bin/env python3
"""Build a VFS overlay that lets the installed CommandLineTools Swift compiler
compile against the installed macOS SDK despite the compiler/SDK patch-version
mismatch and the duplicate SwiftBridging module map.
"""
import json
import pathlib
import re
import shutil
import subprocess
import sys


def main() -> int:
    sdk = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else pathlib.Path(
        "/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk"
    )
    out = pathlib.Path(sys.argv[2]) if len(sys.argv) > 2 else pathlib.Path(__file__).resolve().parent / ".overlay"
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)

    compiler_out = subprocess.run(
        ["swiftc", "--version"], capture_output=True, text=True, check=True
    ).stdout
    m = re.search(r"swiftlang-[0-9.]+ clang-[0-9.]+", compiler_out)
    if not m:
        raise SystemExit("could not determine swift compiler version")
    repl = m.group(0)
    pat = re.compile(r"swiftlang-[0-9.]+ clang-[0-9.]+")

    roots = []
    patched = 0
    for f in sdk.rglob("*.swiftinterface"):
        try:
            txt = f.read_text(encoding="utf-8")
        except Exception:
            continue
        if "swift-compiler-version" not in txt:
            continue
        new = pat.sub(repl, txt, count=1)
        rel = f.relative_to(sdk)
        dest = out / "sdk" / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(new, encoding="utf-8")
        roots.append({"type": "file", "name": str(f), "external-contents": str(dest)})
        patched += 1

    empty = out / "empty.modulemap"
    empty.write_text("")
    for mm in (
        "/Library/Developer/CommandLineTools/usr/include/swift/module.modulemap",
        "/Library/Developer/CommandLineTools/usr/include/module.modulemap",
    ):
        roots.append({"type": "file", "name": mm, "external-contents": str(empty)})

    (out / "overlay.yaml").write_text(json.dumps({"version": 0, "roots": roots}))
    print(f"overlay prepared: {patched} swiftinterface files -> {out / 'overlay.yaml'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
