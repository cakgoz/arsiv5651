"""DHCP log satirlarini ortak bir kira olayina (LeaseEvent) cevirir.

Desteklenen kaynaklar:
  * Windows DHCP Server denetim gunlugu (DhcpSrvLog-*.log)
  * Palo Alto PAN-OS sistem gunlugu (DHCP alt turu)
  * ISC dhcpd / dhcrelay benzeri syslog satirlari
  * dnsmasq
Wazuh arsivlerindeki (archives.json) JSON satirlari icin full_log alani okunur.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import datetime, tzinfo
from typing import Callable, Iterable, Iterator, Optional

# Olay adlari (CSV'ye yazilan, Turkce)
ASSIGN = "ATAMA"
RENEW = "YENILEME"
RELEASE = "BIRAKMA"
EXPIRE = "SURE_DOLDU"
DELETE = "SILME"


@dataclass(frozen=True, order=True)
class LeaseEvent:
    ts: datetime          # saat dilimli zaman
    action: str           # ATAMA / YENILEME / BIRAKMA / SURE_DOLDU / SILME
    ip: str
    mac: str              # aa:bb:cc:dd:ee:ff bicimi
    hostname: str
    source: str           # windows-dhcp / paloalto / isc-dhcpd / dnsmasq

    def csv_row(self) -> list:
        return [self.ts.isoformat(timespec="seconds"), self.action, self.ip,
                self.mac, self.hostname, self.source]


CSV_HEADER = ["zaman", "olay", "ic_ip", "mac", "bilgisayar_adi", "kaynak"]

_IPV4 = r"(?:\d{1,3}\.){3}\d{1,3}"
_MAC_ANY = r"(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}|[0-9A-Fa-f]{12}"


def normalize_mac(raw: str) -> str:
    """Her turlu MAC yazimini aa:bb:cc:dd:ee:ff bicimine cevirir."""
    hexonly = re.sub(r"[^0-9A-Fa-f]", "", raw).lower()
    if len(hexonly) != 12:
        raise ValueError(f"gecersiz MAC: {raw!r}")
    return ":".join(hexonly[i:i + 2] for i in range(0, 12, 2))


def _valid_ip(ip: str) -> bool:
    parts = ip.split(".")
    return len(parts) == 4 and all(p.isdigit() and 0 <= int(p) <= 255 for p in parts)


# ---------------------------------------------------------------- Windows
# ID,Date,Time,Description,IP Address,Host Name,MAC Address,...
_WIN_RE = re.compile(
    r"(?:^|\s)(?P<id>\d{2}),(?P<date>\d{2}/\d{2}/\d{2,4}),(?P<time>\d{2}:\d{2}:\d{2}),"
    r"(?P<desc>[^,]*),(?P<ip>[^,]*),(?P<host>[^,]*),(?P<mac>[^,]*)"
)
_WIN_ACTIONS = {"10": ASSIGN, "11": RENEW, "12": RELEASE, "16": DELETE,
                "17": EXPIRE, "18": EXPIRE}


def parse_windows(line: str, tz: tzinfo, date_order: str = "MDY") -> Optional[LeaseEvent]:
    m = _WIN_RE.search(line)
    if not m or m.group("id") not in _WIN_ACTIONS:
        return None
    ip, mac = m.group("ip").strip(), m.group("mac").strip()
    if not _valid_ip(ip) or not mac:
        return None
    a, b, y = m.group("date").split("/")
    month, day = (a, b) if date_order.upper() == "MDY" else (b, a)
    year = int(y) + 2000 if len(y) == 2 else int(y)
    hh, mm, ss = (int(x) for x in m.group("time").split(":"))
    try:
        ts = datetime(year, int(month), int(day), hh, mm, ss, tzinfo=tz)
        mac = normalize_mac(mac)
    except ValueError:
        return None
    return LeaseEvent(ts, _WIN_ACTIONS[m.group("id")], ip, mac,
                      m.group("host").strip(), "windows-dhcp")


# --------------------------------------------------------------- Palo Alto
# Ornek aciklama: "DHCP lease started ip 192.0.2.10 --> mac 02:00:00:00:00:01
#                  - hostname PC1, interface ethernet1/2"
_PA_RE = re.compile(
    r"DHCP lease (?P<what>started|ended|renewed|expired)\s+ip\s+(?P<ip>" + _IPV4 + r")"
    r"\s*-+>\s*mac\s+(?P<mac>" + _MAC_ANY + r")"
    r"(?:\s*-\s*hostname\s+(?P<host>[^,\s]*))?",
    re.IGNORECASE,
)
_PA_ACTIONS = {"started": ASSIGN, "renewed": RENEW, "ended": RELEASE, "expired": EXPIRE}

# ---------------------------------------------------------------- ISC dhcpd
_ISC_RE = re.compile(
    r"(?P<what>DHCPACK|DHCPRELEASE|DHCPEXPIRE)\s+(?:on|of)\s+(?P<ip>" + _IPV4 + r")\s+"
    r"(?:to|from)\s+(?P<mac>" + _MAC_ANY + r")(?:\s+\((?P<host>[^)]*)\))?"
)
_ISC_ACTIONS = {"DHCPACK": ASSIGN, "DHCPRELEASE": RELEASE, "DHCPEXPIRE": EXPIRE}

# ------------------------------------------------------------------ dnsmasq
_DNSMASQ_RE = re.compile(
    r"dnsmasq-dhcp\[\d+\]:\s+(?:\d+\s+)?(?P<what>DHCPACK|DHCPRELEASE)\([^)]*\)\s+"
    r"(?P<ip>" + _IPV4 + r")\s+(?P<mac>" + _MAC_ANY + r")(?:\s+(?P<host>\S+))?"
)


def _simple(regex: re.Pattern, actions: dict, source: str, line: str,
            ts: Optional[datetime]) -> Optional[LeaseEvent]:
    m = regex.search(line)
    if not m or ts is None or not _valid_ip(m.group("ip")):
        return None
    try:
        mac = normalize_mac(m.group("mac"))
    except ValueError:
        return None
    action = actions[m.group("what") if m.group("what") in actions
                     else m.group("what").lower()]
    return LeaseEvent(ts, action, m.group("ip"), mac, (m.group("host") or "").strip(), source)


_SYSLOG_TS = re.compile(r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})")
_ISO_TS = re.compile(r"(?P<iso>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})")
_PA_TS = re.compile(r"(?P<pa>\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2})")
_MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1)}


def line_timestamp(line: str, tz: tzinfo, fallback: Optional[datetime]) -> Optional[datetime]:
    """Satirin icindeki zamani bulur; bulamazsa fallback (or. Wazuh zamani) doner."""
    m = _PA_TS.search(line)
    if m:
        return datetime.strptime(m.group("pa"), "%Y/%m/%d %H:%M:%S").replace(tzinfo=tz)
    m = _ISO_TS.search(line)
    if m:
        return datetime.fromisoformat(m.group("iso").replace(" ", "T")).replace(tzinfo=tz)
    m = _SYSLOG_TS.search(line)
    if m and fallback is not None:
        hh, mm, ss = (int(x) for x in m.group("time").split(":"))
        return datetime(fallback.year, _MONTHS.get(m.group("mon"), fallback.month),
                        int(m.group("day")), hh, mm, ss, tzinfo=tz)
    return fallback


def parse_line(line: str, tz: tzinfo, fallback_ts: Optional[datetime] = None,
               date_order: str = "MDY") -> Optional[LeaseEvent]:
    """Tek bir ham log satirini dener; taniyamazsa None doner."""
    ev = parse_windows(line, tz, date_order)
    if ev:
        return ev
    if "DHCP" not in line and "dhcp" not in line:
        return None
    ts = line_timestamp(line, tz, fallback_ts)
    for regex, actions, source in ((_PA_RE, _PA_ACTIONS, "paloalto"),
                                   (_ISC_RE, _ISC_ACTIONS, "isc-dhcpd"),
                                   (_DNSMASQ_RE, _ISC_ACTIONS, "dnsmasq")):
        ev = _simple(regex, actions, source, line, ts)
        if ev:
            return ev
    return None


def _wazuh_ts(obj: dict, tz: tzinfo) -> Optional[datetime]:
    raw = obj.get("timestamp")
    if not raw:
        return None
    # Wazuh: 2026-12-13T08:15:02.123+0300
    raw = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", raw)
    try:
        return datetime.fromisoformat(raw).astimezone(tz)
    except ValueError:
        return None


def iter_events(lines: Iterable[str], tz: tzinfo, date_order: str = "MDY",
                on_skip: Optional[Callable[[str], None]] = None) -> Iterator[LeaseEvent]:
    """Ham ya da Wazuh JSON satirlarindan kira olaylarini uretir."""
    for raw in lines:
        line = raw.rstrip("\r\n")
        if not line.strip():
            continue
        fallback = None
        if line.lstrip().startswith("{"):
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                obj = None
            if isinstance(obj, dict):
                fallback = _wazuh_ts(obj, tz)
                line = obj.get("full_log") or ""
        ev = parse_line(line, tz, fallback, date_order)
        if ev:
            yield ev
        elif on_skip:
            on_skip(line)
