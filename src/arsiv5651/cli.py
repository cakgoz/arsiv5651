"""Komut satiri: arsiv5651 isle | geriye-donuk | dogrula"""

from __future__ import annotations

import argparse
import sys
from datetime import date, timedelta
from pathlib import Path
from typing import List, Optional
from zoneinfo import ZoneInfo

from . import __version__, tsa
from .archive import group_by_day, list_day_files, open_text, write_day, write_sha256
from .parsers import iter_events

_MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]


def _add_common(p: argparse.ArgumentParser) -> None:
    p.add_argument("--cikti", required=True, type=Path, help="arsiv dizini (or. NAS baglama noktasi)")
    p.add_argument("--saat-dilimi", default="Europe/Istanbul", help="log saatlerinin dilimi")
    p.add_argument("--windows-tarih", choices=["MDY", "DMY"], default="MDY",
                   help="Windows DHCP gunlugundeki tarih sirasi (varsayilan AA/GG/YY)")
    g = p.add_mutually_exclusive_group()
    g.add_argument("--tsa-config", type=Path, help="yerel TSA icin openssl tsa.cnf yolu")
    g.add_argument("--tsa-url", help="dis RFC 3161 TSA adresi (http/https)")
    p.add_argument("--tsa-bolum", help="tsa.cnf icindeki bolum adi (varsayilan tsa_config1)")
    p.add_argument("--damgasiz", action="store_true", help="zaman damgasi alma (yalniz deneme)")


def _stamp(path: Path, args: argparse.Namespace) -> str:
    write_sha256(path)
    if args.damgasiz:
        return "damgasiz"
    if args.tsa_config:
        tsa.stamp_local(path, args.tsa_config, args.tsa_bolum)
    elif args.tsa_url:
        tsa.stamp_http(path, args.tsa_url)
    else:
        raise SystemExit("hata: --tsa-config, --tsa-url ya da --damgasiz verilmeli")
    return tsa.stamp_time(path)


def _process(files: List[Path], args: argparse.Namespace,
             only: Optional[set] = None) -> int:
    tz = ZoneInfo(args.saat_dilimi)
    skipped = 0

    def _skip(_line: str) -> None:
        nonlocal skipped
        skipped += 1

    def _lines():
        for f in files:
            if not f.exists():
                print(f"uyari: dosya yok, atlandi: {f}", file=sys.stderr)
                continue
            yield from open_text(f)

    days = group_by_day(iter_events(_lines(), tz, args.windows_tarih, _skip))
    total = 0
    for day in sorted(days):
        if only is not None and day not in only:
            continue
        path = write_day(args.cikti, day, days[day])
        total += len(days[day])
        if path is None:
            print(f"{day}: degisiklik yok ({len(days[day])} kayit)")
            continue
        when = _stamp(path, args)
        print(f"{day}: {path.name} yazildi, {len(days[day])} kayit, damga: {when}")
    print(f"toplam {total} DHCP kaydi, {skipped} ilgisiz satir atlandi")
    return 0


def cmd_isle(args: argparse.Namespace) -> int:
    only = None
    if args.tarih:
        only = {date.fromisoformat(args.tarih)}
    elif args.dun:
        only = {date.today() - timedelta(days=1)}
    return _process(args.girdi, args, only)


def wazuh_archive_files(root: Path, start: date, end: date) -> List[Path]:
    """/var/ossec/logs/archives/YYYY/Mon/ossec-archive-DD.json(.gz) dosyalari."""
    files = []
    d = start
    while d <= end:
        base = root / f"{d:%Y}" / _MONTHS[d.month - 1]
        for name in (f"ossec-archive-{d:%d}.json.gz", f"ossec-archive-{d:%d}.json",
                     f"ossec-archive-{d:%d}.log.gz", f"ossec-archive-{d:%d}.log"):
            if (base / name).exists():
                files.append(base / name)
                break
        d += timedelta(days=1)
    return files


def cmd_geriye(args: argparse.Namespace) -> int:
    start, end = date.fromisoformat(args.baslangic), date.fromisoformat(args.bitis)
    files = wazuh_archive_files(args.arsiv_dizini, start, end)
    if not files:
        print("bu tarih araliginda Wazuh arsiv dosyasi bulunamadi", file=sys.stderr)
        return 1
    print(f"{len(files)} arsiv dosyasi okunacak")
    # Gun sinirlarinda bir sonraki dosyaya tasan kayitlar da araliga dahil edilir.
    only = {start + timedelta(days=i) for i in range((end - start).days + 1)}
    return _process(files, args, only)


def cmd_dogrula(args: argparse.Namespace) -> int:
    bad = 0
    files = list_day_files(args.cikti)
    for f in files:
        try:
            tsa.verify(f, args.ca, args.tsa_sertifika)
            print(f"TAMAM  {f.name}  ({tsa.stamp_time(f)})")
        except tsa.TsaError as e:
            bad += 1
            print(f"HATA   {f.name}  {e}")
    print(f"{len(files)} dosya, {bad} hatali")
    return 1 if bad else 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="arsiv5651", description=(
        "DHCP kayitlarindan 5651 icin gunluk, zaman damgali ic IP dagitim arsivi uretir."))
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="komut", required=True)

    s = sub.add_parser("isle", help="log dosyalarini isle (Wazuh archives.json, DHCP loglari)")
    s.add_argument("girdi", nargs="+", type=Path, help="okunacak dosyalar (.gz olabilir)")
    when = s.add_mutually_exclusive_group()
    when.add_argument("--tarih", help="yalniz bu gunu yaz (YYYY-AA-GG)")
    when.add_argument("--dun", action="store_true", help="yalniz dunu yaz (gunluk cron icin)")
    _add_common(s)
    s.set_defaults(func=cmd_isle)

    s = sub.add_parser("geriye-donuk", help="eski Wazuh arsivlerini tarih araligiyla isle")
    s.add_argument("--arsiv-dizini", type=Path, default=Path("/var/ossec/logs/archives"))
    s.add_argument("--baslangic", required=True, help="YYYY-AA-GG")
    s.add_argument("--bitis", required=True, help="YYYY-AA-GG")
    _add_common(s)
    s.set_defaults(func=cmd_geriye)

    s = sub.add_parser("dogrula", help="arsivdeki butun zaman damgalarini dogrula")
    s.add_argument("--cikti", required=True, type=Path)
    s.add_argument("--ca", required=True, type=Path, help="TSA kok sertifikasi (ca.crt)")
    s.add_argument("--tsa-sertifika", type=Path, help="yerel TSA sertifikasi (tsa.crt)")
    s.set_defaults(func=cmd_dogrula)
    return p


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
