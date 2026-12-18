#!/bin/sh
set -e
mkdir -p /data
# Самоподписанный сертификат, если своего нет (положите cert.pem/key.pem в ./data, чтобы заменить)
if [ ! -f /data/cert.pem ] || [ ! -f /data/key.pem ]; then
  H="${PUBLIC_HOST:-$(hostname -I 2>/dev/null | awk '{print $1}')}"; H="${H:-localhost}"
  case "$H" in *[!0-9.]*) SAN="DNS:$H" ;; *) SAN="IP:$H" ;; esac
  openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "/CN=$H" -addext "subjectAltName=$SAN" -keyout /data/key.pem -out /data/cert.pem
  chmod 600 /data/key.pem
fi
# 1 воркер обязателен: сессии хранятся в памяти процесса
exec gunicorn -w 1 --threads 16 -t 180 -b 0.0.0.0:${PORT:-8443} --certfile /data/cert.pem --keyfile /data/key.pem --access-logfile - app:app
