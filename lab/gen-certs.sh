#!/usr/bin/env bash
# Throwaway PKI for the brokr lab (valid 90 days, regenerated on every run).
#   ca.pem / ca.key            lab CA
#   server.pem / server.key    broker certificate for localhost and 127.0.0.1 (hardened brokers)
#   bad-server.pem / .key      self-signed certificate for the wrong name (bad brokers)
#   alice, bob, seeder         client certificates, CN = user name
set -euo pipefail
d="${1:-$(dirname "$0")/certs}"
mkdir -p "$d"
cd "$d"

openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 90 \
  -keyout ca.key -out ca.pem -subj "/CN=brokr lab CA" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null

leaf() {
  local name="$1" cn="$2" eku="$3" san="${4:-}"
  openssl req -newkey rsa:2048 -nodes -sha256 -keyout "$name.key" -out "$name.csr" -subj "/CN=$cn" 2>/dev/null
  {
    echo "basicConstraints=CA:FALSE"
    echo "keyUsage=critical,digitalSignature,keyEncipherment"
    echo "extendedKeyUsage=$eku"
    if [ -n "$san" ]; then echo "subjectAltName=$san"; fi
  } > "$name.ext"
  openssl x509 -req -sha256 -days 90 -in "$name.csr" -CA ca.pem -CAkey ca.key -CAcreateserial \
    -out "$name.pem" -extfile "$name.ext" 2>/dev/null
  rm -f "$name.csr" "$name.ext"
}

leaf server localhost serverAuth "DNS:localhost,IP:127.0.0.1"
for user in alice bob seeder; do
  leaf "$user" "$user" clientAuth
done

openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 90 \
  -keyout bad-server.key -out bad-server.pem -subj "/CN=wrong.example" \
  -addext "subjectAltName=DNS:wrong.example" 2>/dev/null

# Brokers run as unprivileged users inside their containers; lab keys only.
chmod 644 ./*.pem ./*.key
echo "lab certificates in $d"
