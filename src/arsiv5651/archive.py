"""Gunluk 5651 CSV dosyalarini yazar, ozetler ve zaman damgasi alir."""

from __future__ import annotations

import csv
import gzip
import hashlib
import io
import os
from datetime import date, datetime
from pathlib import Path
from typing import Dict, Iterable, Iterator, List, Optional, Set

from .parsers import CSV_HEADER, LeaseEvent


def open_text(path: Path) -> Iterator[str]:
    """Duz ya da .gz dosyayi satir satir okur (bozuk karakterleri atlar)."""
    opener = gzip.open if str(path).endswith(".gz") else open
    with opener(path, "rt", encoding="utf-8", errors="replace") as fh:  # type: ignore[arg-type]
        yield from fh


def group_by_day(events: Iterable[LeaseEvent]) -> Dict[date, Set[LeaseEvent]]:
    days: Dict[date, Set[LeaseEvent]] = {}
    for ev in events:
        days.setdefault(ev.ts.date(), set()).add(ev)
    return days


def day_path(out_dir: Path, day: date) -> Path:
    return out_dir / f"{day:%Y}" / f"{day:%m}" / f"5651-{day:%Y-%m-%d}.csv"


def read_existing(path: Path) -> Set[tuple]:
    if not path.exists():
        return set()
    with open(path, newline="", encoding="utf-8") as fh:
        rows = list(csv.reader(fh))
    return {tuple(r) for r in rows[1:] if r}


def write_day(out_dir: Path, day: date, events: Iterable[LeaseEvent]) -> Optional[Path]:
    """Gunun dosyasini (varsa eskisiyle birlestirip) sirali ve tekrarsiz yazar.

    Dosya degismediyse None doner, boylece mevcut zaman damgasi bozulmaz.
    Imzali bir gun dosyasi degisirse eski imza .eski uzantisiyla saklanir.
    """
    path = day_path(out_dir, day)
    old = read_existing(path)
    rows = old | {tuple(e.csv_row()) for e in events}
    if rows == old:
        return None
    path.parent.mkdir(parents=True, exist_ok=True)
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(CSV_HEADER)
    w.writerows(sorted(rows))
    tmp = path.with_suffix(".csv.tmp")
    tmp.write_text(buf.getvalue(), encoding="utf-8")
    for ext in (".sha256", ".tsr", ".tsq"):
        sig = Path(str(path) + ext)
        if sig.exists():
            sig.replace(Path(str(sig) + f".eski-{datetime.now():%Y%m%d%H%M%S}"))
    os.replace(tmp, path)
    return path


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def write_sha256(path: Path) -> Path:
    out = Path(str(path) + ".sha256")
    out.write_text(f"{sha256_file(path)}  {path.name}\n", encoding="utf-8")
    return out


def list_day_files(out_dir: Path) -> List[Path]:
    return sorted(out_dir.glob("*/*/5651-*.csv"))
