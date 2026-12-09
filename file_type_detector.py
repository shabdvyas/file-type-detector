#!/usr/bin/env python3
"""File Type Detector - identify a file's real type from its magic bytes.

File extensions can lie. This tool reads the first bytes of each file
("magic numbers") and reports the actual format, flagging mismatches
between the extension and the detected type.

Usage:
    python3 file_type_detector.py photo.png document.pdf
    python3 file_type_detector.py ~/Downloads/*
    python3 file_type_detector.py --dir ~/Downloads
"""

import argparse
import os
import sys

# (magic bytes prefix, detected type, common extensions)
SIGNATURES = [
    (b"\x89PNG\r\n\x1a\n", "PNG image", {".png"}),
    (b"\xff\xd8\xff", "JPEG image", {".jpg", ".jpeg"}),
    (b"GIF87a", "GIF image", {".gif"}),
    (b"GIF89a", "GIF image", {".gif"}),
    (b"%PDF-", "PDF document", {".pdf"}),
    (b"PK\x03\x04", "ZIP archive", {".zip", ".docx", ".xlsx", ".pptx", ".jar"}),
    (b"PK\x05\x06", "ZIP archive (empty)", {".zip"}),
    (b"\x7fELF", "ELF executable (Linux)", {""}),
    (b"MZ", "Windows executable (PE)", {".exe", ".dll"}),
    (b"\x1f\x8b", "GZIP archive", {".gz"}),
    (b"BZh", "BZIP2 archive", {".bz2"}),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip archive", {".7z"}),
    (b"Rar!\x1a\x07\x00", "RAR archive", {".rar"}),
    (b"\x00\x00\x01\x00", "ICO icon", {".ico"}),
    (b"RIFF", "RIFF container (WAV/AVI/WebP)", {".wav", ".avi", ".webp"}),
    (b"\xff\xfb", "MP3 audio", {".mp3"}),
    (b"ID3", "MP3 audio (ID3 tag)", {".mp3"}),
    (b"\x00\x00\x00\x18ftyp", "MP4 video", {".mp4", ".m4v"}),
    (b"\x00\x00\x00\x20ftyp", "MP4 video", {".mp4", ".m4v"}),
    (b"\x1a\x45\xdf\xa3", "Matroska / WebM video", {".mkv", ".webm"}),
    (b"\xff\xfe", "UTF-16 text (LE)", {".txt"}),
    (b"\xef\xbb\xbf", "UTF-8 text (BOM)", {".txt", ".md", ".csv"}),
    (b"SQLite format 3\x00", "SQLite database", {".db", ".sqlite", ".sqlite3"}),
    (b"\x25\x21\x50\x53", "PostScript document", {".ps", ".eps"}),
]


def detect(path):
    """Return (type_name, expected_extensions) for a file, or None."""
    try:
        with open(path, "rb") as fh:
            header = fh.read(32)
    except OSError as exc:
        return ("unreadable: " + str(exc), set())
    if not header:
        return ("Empty file", set())
    for magic, name, exts in SIGNATURES:
        if header.startswith(magic):
            return (name, exts)
    # Fallback: printable text?
    try:
        header.decode("utf-8")
        if all(32 <= b < 127 or b in (9, 10, 13) for b in header):
            return ("Plain text (no magic bytes)", {".txt", ".md", ".csv",
                                                    ".py", ".json", ".html"})
    except UnicodeDecodeError:
        pass
    return ("Unknown binary format", set())


def report(path):
    """Print one line describing a file's detected type."""
    if not os.path.isfile(path):
        print(f"{path}: not a file")
        return
    ftype, exts = detect(path)
    ext = os.path.splitext(path)[1].lower()
    size = os.path.getsize(path)
    status = ""
    if exts and ext and ext not in exts:
        status = f"  <-- WARNING: extension {ext!r} does not match ({', '.join(sorted(exts))} expected)"
    elif exts and not ext:
        status = "  (no extension)"
    print(f"{path} [{size} bytes]: {ftype}{status}")


def main():
    parser = argparse.ArgumentParser(
        description="Detect a file's real type from its magic bytes.")
    parser.add_argument("paths", nargs="*", help="Files to check")
    parser.add_argument("--dir", metavar="FOLDER",
                        help="Check every file in a folder (non-recursive)")
    args = parser.parse_args()

    targets = list(args.paths)
    if args.dir:
        if not os.path.isdir(args.dir):
            parser.error(f"Not a directory: {args.dir}")
        targets += [os.path.join(args.dir, f)
                    for f in sorted(os.listdir(args.dir))
                    if os.path.isfile(os.path.join(args.dir, f))]
    if not targets:
        # Demo: check this script itself (plain text) and its folder.
        targets = [os.path.abspath(__file__)]
        print("No files given, checking this script as a demo:\n")

    for target in targets:
        report(target)


if __name__ == "__main__":
    main()
