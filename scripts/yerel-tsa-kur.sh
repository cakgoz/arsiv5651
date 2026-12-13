#!/usr/bin/env bash
# Yerel RFC 3161 zaman damgasi otoritesi (TSA) kurar: kok sertifika + TSA sertifikasi
# + openssl tsa.cnf. Ek paket gerekmez, yalniz openssl.
#
# Kullanim:  sudo ./scripts/yerel-tsa-kur.sh [/etc/arsiv5651/tsa] ["Kurum Adi"]
set -euo pipefail

DIR="${1:-/etc/arsiv5651/tsa}"
ORG="${2:-Yerel 5651 Arsivi}"
DAYS_CA=7300     # 20 yil
DAYS_TSA=3650    # 10 yil

if [ -e "$DIR/tsa.cnf" ]; then
  echo "hata: $DIR/tsa.cnf zaten var; mevcut TSA'nin uzerine yazilmaz." >&2
  exit 1
fi

umask 077
mkdir -p "$DIR"
cd "$DIR"

# Herkesin cakismadan kullanabilecegi bir politika numarasi (2.25.<UUID>)
POLICY="2.25.$(python3 -c 'import uuid;print(uuid.uuid4().int)')"

openssl req -x509 -newkey rsa:4096 -nodes -sha256 -days "$DAYS_CA" \
  -keyout ca.key -out ca.crt -subj "/O=$ORG/CN=$ORG Kok Sertifika" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign"

openssl req -newkey rsa:3072 -nodes -sha256 -keyout tsa.key -out tsa.csr \
  -subj "/O=$ORG/CN=$ORG Zaman Damgasi"

cat > tsa-ext.cnf <<EXT
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,nonRepudiation
extendedKeyUsage=critical,timeStamping
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
EXT

openssl x509 -req -in tsa.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -sha256 -days "$DAYS_TSA" -extfile tsa-ext.cnf -out tsa.crt
rm -f tsa.csr tsa-ext.cnf

echo 01 > serial

cat > tsa.cnf <<CNF
[ tsa ]
default_tsa = tsa_config1

[ tsa_config1 ]
dir              = $DIR
serial           = \$dir/serial
crypto_device    = builtin
signer_cert      = \$dir/tsa.crt
certs            = \$dir/ca.crt
signer_key       = \$dir/tsa.key
signer_digest    = sha256
default_policy   = $POLICY
digests          = sha256, sha384, sha512
accuracy         = secs:1
ordering         = yes
tsa_name         = yes
ess_cert_id_chain = no
ess_cert_id_alg  = sha256
CNF

echo
echo "Yerel TSA hazir: $DIR"
echo "  Kok sertifika : $DIR/ca.crt   (dogrulamada --ca ile verilir)"
echo "  TSA sertifika : $DIR/tsa.crt  (dogrulamada --tsa-sertifika ile verilir)"
echo "  Ayar dosyasi  : $DIR/tsa.cnf  (islemede --tsa-config ile verilir)"
echo
echo "ca.key dosyasini sunucudan alip guvenli bir yerde saklamaniz onerilir;"
echo "gunluk damga icin yalniz tsa.key gerekir."
