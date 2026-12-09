#!/bin/sh
set -eu

mkdir -p /certs
if [ ! -s /certs/localhost-cert.pem ] || [ ! -s /certs/localhost-key.pem ]; then
  openssl req -x509 -newkey rsa:2048 -nodes -days 30 \
    -keyout /certs/localhost-key.pem \
    -out /certs/localhost-cert.pem \
    -subj '/CN=localhost test CA' \
    -addext 'subjectAltName=DNS:localhost,DNS:testserver,IP:127.0.0.1'
  chmod 0644 /certs/localhost-cert.pem
  chmod 0600 /certs/localhost-key.pem
fi

exec /testserver --http-addr 0.0.0.0:8090 --https-addr 0.0.0.0:8443 \
  --cert /certs/localhost-cert.pem --key /certs/localhost-key.pem
