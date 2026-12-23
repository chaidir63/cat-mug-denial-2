#!/usr/bin/env python3
"""Verify and deploy the entry image for the make.fun Cat & Mug Denial challenge."""

import hashlib
import os
import shutil
import struct
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
ENTRY_PNG = os.path.join(SCRIPT_DIR, "entry.png")
PINSIZE = 1048576
PIN_SHA256 = "d155cc6864299828ef534b1fe56d9ed419b4c28fe1987b8b1e2045aaa4788fbb"


def _png_signature(path: str) -> bool:
    with open(path, "rb") as fh:
        return fh.read(8) == b"\x89PNG\r\n\x1a\n"


def _ihdr_dimensions(path: str) -> tuple[int, int]:
    with open(path, "rb") as fh:
        fh.read(8)  # signature
        chunk_len = fh.read(4)
        chunk_type = fh.read(4)
        if chunk_type != b"IHDR":
            raise ValueError("First chunk is not IHDR")
        data = fh.read(struct.unpack(">I", chunk_len)[0])
        width, height = struct.unpack(">II", data[:8])
    return width, height


def _file_sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def verify(path: str) -> None:
    """Validate entry.png against the expected PNG constraints."""
    if not os.path.isfile(path):
        print(f"ERROR: entry image not found at {path}", file=sys.stderr)
        sys.exit(1)

    if not _png_signature(path):
        print("ERROR: file is not a valid PNG", file=sys.stderr)
        sys.exit(1)

    width, height = _ihdr_dimensions(path)
    if width != 1024 or height != 1024:
        print(f"ERROR: expected 1024x1024, got {width}x{height}", file=sys.stderr)
        sys.exit(1)

    if os.path.getsize(path) > PINSIZE:
        print(f"ERROR: file size {os.path.getsize(path)} exceeds {PINSIZE} bytes", file=sys.stderr)
        sys.exit(1)

    digest = _file_sha256(path)
    if digest != PIN_SHA256:
        print(f"ERROR: SHA-256 mismatch (got {digest})", file=sys.stderr)
        sys.exit(1)

    print(f"entry.png verified OK  ({width}x{height}, {_file_sha256(path)})")


def deploy(path: str) -> None:
    """Copy the verified image to the output directory."""
    for out_dir in ("/output", "./output"):
        try:
            if out_dir == "/output":
                if not os.access("/output", os.W_OK):
                    print("/output not writable, falling back to ./output")
                    continue
            os.makedirs(out_dir, exist_ok=True)
            dst = os.path.join(out_dir, "entry.png")
            shutil.copy2(path, dst)
            print(f"Copied entry.png -> {dst}")
            return
        except OSError as exc:
            print(f"{out_dir}: {exc}", file=sys.stderr)
            continue
    print("ERROR: could not write to /output or ./output — "
          "check permissions on /output or create ./output/", file=sys.stderr)
    sys.exit(1)


def main() -> None:
    verify(ENTRY_PNG)
    deploy(ENTRY_PNG)


if __name__ == "__main__":
    main()
