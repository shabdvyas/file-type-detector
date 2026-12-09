# File Type Detector

![Python](https://img.shields.io/badge/python-3.8%2B-blue) ![License](https://img.shields.io/badge/license-MIT-green) ![Stdlib](https://img.shields.io/badge/stdlib-only-orange)

Identify a file's real type from its magic bytes — because file extensions can lie.

## Features

- Detects 25+ formats from magic numbers: PNG, JPEG, GIF, PDF, ZIP, MP3, MP4, SQLite, executables, archives, and more
- Warns when a file's extension does not match its detected type
- Check single files, many files at once, or a whole folder with `--dir`
- Falls back to plain-text detection for files with no magic bytes

## How to Run

```bash
python3 file_type_detector.py photo.png document.pdf
python3 file_type_detector.py ~/Downloads/*
python3 file_type_detector.py --dir ~/Downloads
```

## Example Output

```
$ python3 file_type_detector.py tip-calculator/tip_calculator.py
tip-calculator/tip_calculator.py [2858 bytes]: Plain text (no magic bytes)
```

## Author

Shabd Vyas
