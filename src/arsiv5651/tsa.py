"""RFC 3161 zaman damgasi: yerel OpenSSL TSA ya da HTTP uzerinden dis TSA.

Butun kriptografik isler sistemdeki `openssl` komutuyla yapilir; ek Python
paketi gerekmez.
"""

from __future__ import annotations

import subprocess
import urllib.request
from pathlib import Path
from typing import Optional


class TsaError(RuntimeError):
    pass


def _run(args: list) -> str:
    res = subprocess.run(args, capture_output=True, text=True)
    if res.returncode != 0:
        msg = [l for l in (res.stderr or res.stdout).splitlines() if l.strip()]
        raise TsaError(f"{' '.join(args[:3])} basarisiz: {msg[-1] if msg else res.returncode}")
    return res.stdout


def make_query(data: Path) -> Path:
    tsq = Path(str(data) + ".tsq")
    _run(["openssl", "ts", "-query", "-data", str(data), "-sha256", "-cert",
          "-out", str(tsq)])
    return tsq


def stamp_local(data: Path, config: Path, section: Optional[str] = None) -> Path:
    """Yerel TSA (openssl ts -reply) ile .tsr uretir."""
    tsq = make_query(data)
    tsr = Path(str(data) + ".tsr")
    args = ["openssl", "ts", "-reply", "-config", str(config),
            "-queryfile", str(tsq), "-out", str(tsr)]
    if section:
        args[4:4] = ["-section", section]
    _run(args)
    return tsr


def stamp_http(data: Path, url: str, timeout: int = 30) -> Path:
    """Dis bir RFC 3161 TSA sunucusuna istek gonderip .tsr kaydeder."""
    tsq = make_query(data)
    req = urllib.request.Request(url, data=tsq.read_bytes(), method="POST",
                                 headers={"Content-Type": "application/timestamp-query"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 (kullanici URL'si)
            body = resp.read()
    except OSError as e:  # URLError, zaman asimi
        raise TsaError(f"TSA sunucusuna ulasilamadi ({url}): {e}") from e
    tsr = Path(str(data) + ".tsr")
    tsr.write_bytes(body)
    _run(["openssl", "ts", "-reply", "-in", str(tsr), "-text"])  # bicim kontrolu
    return tsr


def verify(data: Path, ca_file: Path, untrusted: Optional[Path] = None) -> None:
    tsr = Path(str(data) + ".tsr")
    if not tsr.exists():
        raise TsaError(f"zaman damgasi yok: {tsr.name}")
    args = ["openssl", "ts", "-verify", "-data", str(data), "-in", str(tsr),
            "-CAfile", str(ca_file)]
    if untrusted:
        args += ["-untrusted", str(untrusted)]
    _run(args)


def stamp_time(data: Path) -> str:
    """.tsr icindeki zaman bilgisini okunur metin olarak doner."""
    out = _run(["openssl", "ts", "-reply", "-in", str(data) + ".tsr", "-text"])
    for line in out.splitlines():
        if line.strip().startswith("Time stamp:"):
            return line.split(":", 1)[1].strip()
    return "?"
