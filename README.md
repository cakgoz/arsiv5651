# arsiv5651

DHCP kayıtlarından **5651 sayılı Kanun** kapsamında tutulan iç IP dağıtım kayıtlarını
günlük dosyalara ayıran, her dosyayı **RFC 3161 zaman damgası** ile mühürleyen ve
sonradan doğrulayan küçük, bağımlılıksız bir araç. Wazuh arşivleriyle (`archives.json`)
doğrudan çalışır, ama düz log dosyalarını da okur.

*English summary: [README.en.md](README.en.md)*

## Neden?

Türkiye'de internet erişimini toplu olarak sağlayan kurumlar (kamu kurumları, okullar,
organize sanayi bölgeleri, oteller, kafeler, işyerleri) iç IP dağıtım kayıtlarını
saklamak ve bu kayıtların değiştirilmediğini gösterebilmek zorunda. Piyasadaki çözümler
genellikle ücretli kutu ürünler. Wazuh gibi ücretsiz bir SIEM zaten kuruluysa, eksik
olan tek şey kayıtları ayıklayıp düzenli ve damgalı biçimde arşivlemektir. Bu araç
tam olarak bunu yapar:

- Wazuh'a gelen **tüm** logların içinden yalnız DHCP kira olaylarını ayıklar,
  böylece NAS'a yalnız gereken küçük dosyalar gider.
- Her gün için tek bir CSV yazar: `zaman, olay, iç IP, MAC, bilgisayar adı, kaynak`.
- Dosyanın SHA-256 özetini ve RFC 3161 zaman damgasını (`.tsr`) yanına koyar.
- Yerel bir zaman damgası otoritesini (TSA) tek komutla kurar ya da dış bir TSA kullanır.
- Geçmiş Wazuh arşivlerini tarih aralığıyla geriye dönük işler.
- Arşivin tamamını tek komutla doğrular; değiştirilmiş dosyayı bulur.

> **Hukuki not:** Bu araç teknik bir yardımcıdır, hukuki danışmanlık değildir.
> İnternet Toplu Kullanım Sağlayıcıları Hakkında Yönetmelik ve değişiklikleri
> (ör. 11.04.2017 tarihli Resmî Gazete) iç IP dağıtım kayıtlarının elektronik ortamda
> tutulmasını ve belirli süre saklanmasını ister. Kurumunuza düşen yükümlülüğü
> (saklama süresi, damga türü, nitelikli elektronik zaman damgası gerekip gerekmediği)
> hukuk biriminizle doğrulayın. Yerel TSA kendi kurduğunuz bir otoritedir; nitelikli
> elektronik zaman damgası gerekiyorsa `--tsa-url` ile yetkili bir sağlayıcının
> adresini verin.

## Desteklenen kaynaklar

| Kaynak | Örnek satır |
|---|---|
| Windows DHCP Server denetim günlüğü (`DhcpSrvLog-*.log`) | `10,12/14/26,08:15:02,Assign,192.0.2.10,pc-01,020000000001,...` |
| Palo Alto PAN-OS sistem günlüğü (DHCP) | `DHCP lease started ip 198.51.100.50 --> mac 02:00:00:00:00:32 - hostname phone-04, ...` |
| ISC dhcpd | `dhcpd[812]: DHCPACK on 203.0.113.7 to 02:00:00:00:00:07 (tv-05) via eth0` |
| dnsmasq | `dnsmasq-dhcp[455]: 1234 DHCPACK(br0) 203.0.113.8 02:00:00:00:00:08 tablet-06` |

Satırlar doğrudan dosyadan ya da Wazuh `archives.json` içindeki `full_log` alanından
okunur. Kendi cihazınızın log biçimi farklıysa `tests/ornekler/` altına bir örnek
ekleyip issue açın.

## Kurulum

Gereken: Linux, Python 3.9+ ve `openssl` (Ubuntu/Debian'da hazır gelir). Ek Python
paketi yok.

Wazuh manager sunucusunda:

```bash
sudo python3 -m venv /opt/arsiv5651
sudo /opt/arsiv5651/bin/pip install git+https://github.com/cakgoz/arsiv5651.git
sudo ln -s /opt/arsiv5651/bin/arsiv5651 /usr/local/bin/arsiv5651
```

### 1. Wazuh'u hazırlayın

- Manager'da `logall_json` açık olmalı: [ornek-ayarlar/wazuh-ossec-manager.conf](ornek-ayarlar/wazuh-ossec-manager.conf)
- Windows DHCP sunucusundaki ajan denetim günlüğünü göndermeli:
  [ornek-ayarlar/wazuh-ajan-windows-dhcp.conf](ornek-ayarlar/wazuh-ajan-windows-dhcp.conf)
- Palo Alto ya da başka cihazlar sistem loglarını syslog ile Wazuh'a gönderiyorsa ek
  ayar gerekmez.

### 2. Yerel zaman damgası otoritesini kurun

```bash
sudo ./scripts/yerel-tsa-kur.sh /etc/arsiv5651/tsa "Kurum Adınız"
```

Bu komut bir kök sertifika, bir TSA sertifikası ve `tsa.cnf` üretir. `ca.key`
dosyasını kurulumdan sonra sunucudan alıp güvenli bir yerde saklamanız önerilir.

### 3. Deneyin

```bash
arsiv5651 isle /var/ossec/logs/archives/archives.json \
  --cikti /mnt/nas5651 --tsa-config /etc/arsiv5651/tsa/tsa.cnf
```

Çıktı düzeni:

```
/mnt/nas5651/2026/12/5651-2026-12-14.csv
/mnt/nas5651/2026/12/5651-2026-12-14.csv.sha256
/mnt/nas5651/2026/12/5651-2026-12-14.csv.tsq
/mnt/nas5651/2026/12/5651-2026-12-14.csv.tsr
```

### 4. Her gece çalıştırın

[ornek-ayarlar/arsiv5651.service](ornek-ayarlar/arsiv5651.service) ve
[arsiv5651.timer](ornek-ayarlar/arsiv5651.timer) dosyalarını `/etc/systemd/system/`
altına koyup:

```bash
sudo systemctl enable --now arsiv5651.timer
```

## Geçmiş arşivleri işlemek

Wazuh'un döndürdüğü `/var/ossec/logs/archives/YYYY/Mon/ossec-archive-DD.json.gz`
dosyalarından geriye dönük arşiv üretmek için:

```bash
arsiv5651 geriye-donuk --baslangic 2026-09-01 --bitis 2026-10-31 \
  --cikti /mnt/nas5651 --tsa-config /etc/arsiv5651/tsa/tsa.cnf
```

Geriye dönük dosyaların damga zamanı, işlemin yapıldığı gündür; kaydın kendi zamanı
CSV'de ayrıca durur.

## Doğrulama

```bash
arsiv5651 dogrula --cikti /mnt/nas5651 \
  --ca /etc/arsiv5651/tsa/ca.crt --tsa-sertifika /etc/arsiv5651/tsa/tsa.crt
```

Her dosya için `TAMAM` ya da `HATA` yazar. Damgadan sonra tek bir karakteri bile
değişmiş dosya `HATA` verir.

## Nasıl çalışır?

- Aynı gün iki kez işlenirse kayıtlar birleştirilir, tekrar eden satır yazılmaz.
  Dosya değişmediyse mevcut damgaya dokunulmaz.
- Damgalı bir gün dosyasına sonradan kayıt eklenirse eski özet ve damga silinmez,
  `.eski-<zaman>` uzantısıyla kenara alınır ve yeni damga alınır.
- Windows DHCP günlüğü tarihi varsayılan olarak `AA/GG/YY` yazar; sunucunuz farklı
  yazıyorsa `--windows-tarih DMY` verin.
- Saat dilimi varsayılan olarak `Europe/Istanbul`; `--saat-dilimi` ile değişir.

## Geliştirme

```bash
python3 -m unittest discover -s tests -v
```

Testler yalnız belgelere ayrılmış IP blokları (RFC 5737) ve yerel yönetilen MAC
adresleri kullanır.

## Lisans

MIT
