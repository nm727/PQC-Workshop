"""Logging utilities for PQC lab."""

from datetime import datetime
from pathlib import Path


def log(source: str, message: str, event_file: Path | None = None) -> None:
    """Log a message to both stdout and event file."""
    ts = datetime.now().strftime("%H:%M:%S")
    line = f"[{ts}] [{source}] {message}"
    print(line)
    
    if event_file:
        event_file.parent.mkdir(parents=True, exist_ok=True)
        with event_file.open("a", encoding="utf-8") as f:
            f.write(f"{line}\n")


def write_text(path: Path, content: str) -> None:
    """Write text to a file, creating directories as needed."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def log_section(title: str, event_file: Path | None = None) -> None:
    """Log a section header with separator lines."""
    log("VIEW", "=" * 72, event_file)
    log("VIEW", title, event_file)
    log("VIEW", "=" * 72, event_file)


def hexdump_lines(data: bytes, start_offset: int = 0) -> list[str]:
    """Generate hexdump-formatted lines."""
    lines: list[str] = []
    width = 16
    for i in range(0, len(data), width):
        chunk = data[i:i + width]
        hex_part = " ".join(f"{b:02x}" for b in chunk)
        ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"0x{start_offset + i:04x}: {hex_part:<47}  {ascii_part}")
    return lines
