#!/bin/bash
# Generates OCSP staple fixtures (DER certs + DER responses + meta.json) into $1.
# Test-only material. Private keys are written next to the certs for local
# regeneration; only DER certificates, responses and meta.json are committed.
# Certificates are committed as DER because the root .gitignore ignores *.pem
# (keys), and the test reads them via X509Certificate(...).raw, which accepts
# DER directly, so no PEM file is needed in a clean checkout.
set -euo pipefail
OUT="${1:?usage: generate.sh <output-dir>}"
mkdir -p "$OUT"
cd "$OUT"

EXPIRY=$(date -u -v+3650d +%y%m%d%H%M%SZ)
REVOKE_DATE=$(date -u -v-1d +%y%m%d%H%M%SZ)

openssl req -x509 -newkey rsa:2048 -nodes -keyout ca-key.pem -out ca.pem -days 3650 \
  -subj "/CN=Test CA/O=Securi Fixture" \
  -addext "basicConstraints=critical,CA:true" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null

cat > leaf-ext.cnf <<'EOF'
subjectAltName=DNS:example.com
basicConstraints=critical,CA:false
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
EOF
cat > leaf-must-ext.cnf <<'EOF'
subjectAltName=DNS:example.com
basicConstraints=critical,CA:false
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
1.3.6.1.5.5.7.1.24=critical,DER:05:00
EOF
cat > responder-ext.cnf <<'EOF'
basicConstraints=critical,CA:false
keyUsage=critical,digitalSignature
extendedKeyUsage=critical,OCSPSigning
1.3.6.1.5.5.7.48.1.5=DER:05:00
EOF

make_leaf() { # name serial cn extfile
  openssl req -newkey rsa:2048 -nodes -keyout "$1-key.pem" -out "$1.csr" -subj "/CN=$3" 2>/dev/null
  openssl x509 -req -in "$1.csr" -CA ca.pem -CAkey ca-key.pem -set_serial "$2" \
    -days 3650 -sha256 -extfile "$4" -out "$1.pem" 2>/dev/null
}
make_leaf leaf-good 0x1001 leaf-good.example.com leaf-ext.cnf
make_leaf leaf-revoked 0x1002 leaf-revoked.example.com leaf-ext.cnf
make_leaf leaf-must 0x1003 leaf-must.example.com leaf-must-ext.cnf
make_leaf leaf-other 0x1004 leaf-other.example.com leaf-ext.cnf

openssl req -newkey rsa:2048 -nodes -keyout responder-key.pem -out responder.csr \
  -subj "/CN=Test OCSP Responder" 2>/dev/null
openssl x509 -req -in responder.csr -CA ca.pem -CAkey ca-key.pem -set_serial 0x2001 \
  -days 3650 -sha256 -extfile responder-ext.cnf -out responder.pem 2>/dev/null

openssl req -x509 -newkey rsa:2048 -nodes -keyout unrelated-key.pem -out unrelated.pem -days 3650 \
  -subj "/CN=Unrelated Signer" \
  -addext "basicConstraints=critical,CA:false" \
  -addext "keyUsage=critical,digitalSignature" \
  -addext "extendedKeyUsage=critical,OCSPSigning" 2>/dev/null

printf 'V\t%s\t\t1001\tunknown\t/CN=leaf-good.example.com\n' "$EXPIRY" > index.txt
printf 'R\t%s\t%s\t1002\tunknown\t/CN=leaf-revoked.example.com\n' "$EXPIRY" "$REVOKE_DATE" >> index.txt
printf 'V\t%s\t\t1003\tunknown\t/CN=leaf-must.example.com\n' "$EXPIRY" >> index.txt
printf 'V\t%s\t\t1004\tunknown\t/CN=leaf-other.example.com\n' "$EXPIRY" >> index.txt
printf 'V\t%s\t\t1005\tunknown\t/CN=leaf-ec.example.com\n' "$EXPIRY" >> index.txt

# EC issuer variant (ECDSA response signature path).
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout ec-ca-key.pem -out ec-ca.pem -days 3650 \
  -subj "/CN=Test EC CA/O=Securi Fixture" \
  -addext "basicConstraints=critical,CA:true" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout leaf-ec-key.pem -out leaf-ec.csr -subj "/CN=leaf-ec.example.com" 2>/dev/null
openssl x509 -req -in leaf-ec.csr -CA ec-ca.pem -CAkey ec-ca-key.pem -set_serial 0x1005 \
  -days 3650 -sha256 -extfile leaf-ext.cnf -out leaf-ec.pem 2>/dev/null

with_alarm() { perl -e 'alarm 15; exec @ARGV' "$@"; }

make_resp() { # leafname respname signer cert extra...
  local leaf="$1" resp="$2" signer_cert="$3" signer_key="$4"; shift 4
  openssl ocsp -issuer ca.pem -cert "$leaf" -reqout "req-$resp" 2>/dev/null
  with_alarm openssl ocsp -index index.txt -CA ca.pem \
    -rsigner "$signer_cert" -rkey "$signer_key" \
    -reqin "req-$resp" -respout "$resp" -ndays 3650 -nrequest 1 "$@" >/dev/null 2>&1
  test -s "$resp"
}
make_resp leaf-good.pem resp-good.der responder.pem responder-key.pem
make_resp leaf-good.pem resp-direct.der ca.pem ca-key.pem -resp_key_id
make_resp leaf-revoked.pem resp-revoked.der responder.pem responder-key.pem
make_resp leaf-good.pem resp-unrelated.der unrelated.pem unrelated-key.pem
make_resp leaf-must.pem resp-must-good.der responder.pem responder-key.pem
# RSA-PSS delegated responder: PSS-SHA256 / MGF1-SHA256 / saltLength 32.
make_resp leaf-good.pem resp-pss.der responder.pem responder-key.pem \
  -rmd sha256 -rsigopt rsa_padding_mode:pss -rsigopt rsa_pss_saltlen:32 \
  -rsigopt rsa_mgf1_md:sha256
# PSS-SHA256 with MGF1-SHA384: differs from the PSS hash; must fail closed.
make_resp leaf-good.pem resp-pss-mgf384.der responder.pem responder-key.pem \
  -rmd sha256 -rsigopt rsa_padding_mode:pss -rsigopt rsa_pss_saltlen:32 \
  -rsigopt rsa_mgf1_md:sha384
openssl ocsp -issuer ec-ca.pem -cert leaf-ec.pem -reqout req-resp-ec-direct.der 2>/dev/null
with_alarm openssl ocsp -index index.txt -CA ec-ca.pem \
  -rsigner ec-ca.pem -rkey ec-ca-key.pem \
  -reqin req-resp-ec-direct.der -respout resp-ec-direct.der -ndays 3650 -nrequest 1 >/dev/null 2>&1
test -s resp-ec-direct.der

# Tracked certificate fixtures: DER form of the 7 certs the test loads.
# responder/unrelated certs stay PEM-only regeneration intermediates;
# the test never loads them directly (they are embedded in the responses).
for c in ca ec-ca leaf-good leaf-revoked leaf-must leaf-other leaf-ec; do
  openssl x509 -in "$c.pem" -outform DER -out "$c.der" 2>/dev/null
  test -s "$c.der"
done

node - "$OUT" <<'NODE'
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const out = process.argv[2];
const files = ['resp-good.der', 'resp-direct.der', 'resp-revoked.der', 'resp-unrelated.der', 'resp-must-good.der', 'resp-ec-direct.der', 'resp-pss.der', 'resp-pss-mgf384.der'];
const responses = {};
for (const file of files) {
  const text = execFileSync('openssl', ['ocsp', '-respin', path.join(out, file), '-resp_text', '-noverify'], { encoding: 'utf8' });
  const pick = (label) => {
    const m = new RegExp(label + ':\\s*(.+)$', 'm').exec(text);
    if (!m) throw new Error(file + ': missing ' + label);
    const t = Date.parse(m[1].trim());
    if (!Number.isFinite(t)) throw new Error(file + ': bad date ' + m[1]);
    return new Date(t).toISOString();
  };
  const producedAt = pick('Produced At');
  const thisUpdate = pick('This Update');
  const nextUpdate = pick('Next Update');
  const base = Math.max(Date.parse(producedAt), Date.parse(thisUpdate)) + 60_000;
  responses[file] = {
    producedAt, thisUpdate, nextUpdate,
    testNow: new Date(base).toISOString(),
    expiredNow: nextUpdate,
    staleNow: new Date(Date.parse(thisUpdate) + 8 * 86400000).toISOString(),
  };
}
fs.writeFileSync(path.join(out, 'meta.json'), JSON.stringify({ responses }, null, 2) + '\n');
console.log(JSON.stringify(responses, null, 2));
NODE
echo "generated into $OUT"
ls -la "$OUT"
