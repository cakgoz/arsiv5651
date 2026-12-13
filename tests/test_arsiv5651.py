import shutil
import subprocess
import sys
import tempfile
import unittest
from datetime import date
from pathlib import Path
from zoneinfo import ZoneInfo

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from arsiv5651 import archive, cli, parsers  # noqa: E402

TZ = ZoneInfo("Europe/Istanbul")
EX = Path(__file__).parent / "ornekler"


def events(name):
    return list(parsers.iter_events(archive.open_text(EX / name), TZ))


class ParserTests(unittest.TestCase):
    def test_windows_log(self):
        evs = events("DhcpSrvLog-Pzt.log")
        self.assertEqual([e.action for e in evs],
                         ["ATAMA", "YENILEME", "BIRAKMA", "ATAMA"])
        self.assertEqual(evs[0].mac, "02:00:00:00:00:01")
        self.assertEqual(evs[3].mac, "02:00:00:00:00:0a")
        self.assertEqual(evs[0].ts.isoformat(), "2026-12-14T08:15:02+03:00")

    def test_windows_dmy(self):
        line = "10,14/12/26,08:15:02,Assign,192.0.2.10,pc,020000000001,,1,0"
        ev = parsers.parse_line(line, TZ, date_order="DMY")
        self.assertEqual(ev.ts.date(), date(2026, 12, 14))

    def test_wazuh_json_mixed_sources(self):
        evs = events("archives.json")
        self.assertEqual({e.source for e in evs},
                         {"windows-dhcp", "paloalto", "isc-dhcpd", "dnsmasq"})
        pa = next(e for e in evs if e.source == "paloalto")
        self.assertEqual((pa.ip, pa.mac, pa.hostname, pa.action),
                         ("198.51.100.50", "02:00:00:00:00:32", "phone-04", "ATAMA"))
        self.assertEqual(pa.ts.isoformat(), "2026-12-15T09:00:59+03:00")

    def test_rejects_garbage(self):
        self.assertIsNone(parsers.parse_line("DHCPACK on 999.1.1.1 to 02:00:00:00:00:01", TZ))
        self.assertIsNone(parsers.parse_line("hello world", TZ))
        with self.assertRaises(ValueError):
            parsers.normalize_mac("zz")


class ArchiveTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def test_write_is_idempotent_and_merges(self):
        evs = events("DhcpSrvLog-Pzt.log")
        day = date(2026, 12, 14)
        p = archive.write_day(self.tmp, day, evs[:2])
        self.assertIsNotNone(p)
        self.assertIsNone(archive.write_day(self.tmp, day, evs[:2]))  # degisiklik yok
        archive.write_sha256(p)
        archive.write_day(self.tmp, day, evs)                      # yeni kayit eklenir
        lines = p.read_text().splitlines()
        self.assertEqual(lines[0], ",".join(parsers.CSV_HEADER))
        self.assertEqual(len(lines), 5)
        self.assertFalse(Path(str(p) + ".sha256").exists())        # eski ozet kenara alindi
        self.assertTrue(list(p.parent.glob("*.sha256.eski-*")))


@unittest.skipUnless(shutil.which("openssl"), "openssl yok")
class EndToEndTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.tsa = self.tmp / "tsa"
        subprocess.run(["bash", str(ROOT / "scripts" / "yerel-tsa-kur.sh"), str(self.tsa),
                        "Deneme"], check=True, capture_output=True)

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def test_process_stamp_verify(self):
        out = self.tmp / "arsiv"
        rc = cli.main(["isle", str(EX / "DhcpSrvLog-Pzt.log"), str(EX / "archives.json"),
                       "--cikti", str(out), "--tsa-config", str(self.tsa / "tsa.cnf")])
        self.assertEqual(rc, 0)
        files = archive.list_day_files(out)
        self.assertEqual([f.name for f in files],
                         ["5651-2026-12-14.csv", "5651-2026-12-15.csv"])
        rc = cli.main(["dogrula", "--cikti", str(out), "--ca", str(self.tsa / "ca.crt"),
                       "--tsa-sertifika", str(self.tsa / "tsa.crt")])
        self.assertEqual(rc, 0)
        # Dosya degistirilirse dogrulama basarisiz olmali
        with open(files[0], "a") as fh:
            fh.write("sahte,satir\n")
        rc = cli.main(["dogrula", "--cikti", str(out), "--ca", str(self.tsa / "ca.crt"),
                       "--tsa-sertifika", str(self.tsa / "tsa.crt")])
        self.assertEqual(rc, 1)

    def test_retro_wazuh_layout(self):
        root = self.tmp / "archives" / "2026" / "Dec"
        root.mkdir(parents=True)
        shutil.copy(EX / "archives.json", root / "ossec-archive-15.json")
        out = self.tmp / "arsiv"
        rc = cli.main(["geriye-donuk", "--arsiv-dizini", str(self.tmp / "archives"),
                       "--baslangic", "2026-12-01", "--bitis", "2026-12-31",
                       "--cikti", str(out), "--tsa-config", str(self.tsa / "tsa.cnf")])
        self.assertEqual(rc, 0)
        self.assertEqual(len(archive.list_day_files(out)), 1)


if __name__ == "__main__":
    unittest.main()
