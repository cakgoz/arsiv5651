# arsiv5651 (English summary)

`arsiv5651` turns DHCP logs into a daily, tamper-evident archive of internal IP
assignments, as required from shared internet access providers in Turkey under
Law No. 5651 (schools, public bodies, industrial zones, hotels, cafés, workplaces).

- Reads Wazuh `archives.json` (the `full_log` field) or plain log files, `.gz` included.
- Parses Windows DHCP Server audit logs, Palo Alto PAN-OS DHCP system logs, ISC dhcpd
  and dnsmasq.
- Writes one CSV per day (`time, event, internal IP, MAC, hostname, source`), merges
  re-runs without duplicates, and keeps old signatures when a signed day changes.
- Seals every file with SHA-256 and an RFC 3161 timestamp, either from a local
  OpenSSL TSA (set up with `scripts/yerel-tsa-kur.sh`) or any external TSA URL.
- Backfills past Wazuh archives by date range and verifies the whole archive with one
  command.
- Pure Python 3.9+ standard library plus the `openssl` CLI; no other dependencies.

```bash
arsiv5651 isle /var/ossec/logs/archives/archives.json --cikti /mnt/archive --tsa-config /etc/arsiv5651/tsa/tsa.cnf
arsiv5651 geriye-donuk --baslangic 2026-09-01 --bitis 2026-10-31 --cikti /mnt/archive --tsa-config /etc/arsiv5651/tsa/tsa.cnf
arsiv5651 dogrula --cikti /mnt/archive --ca /etc/arsiv5651/tsa/ca.crt --tsa-sertifika /etc/arsiv5651/tsa/tsa.crt
```

This is a technical helper, not legal advice. CLI messages and documentation are in
Turkish because the target users are in Turkey; issues and pull requests in English
are welcome.

License: MIT
