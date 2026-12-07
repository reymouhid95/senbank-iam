#!/bin/sh
# Prépare les certificats TLS PostgreSQL avec propriétaire postgres:postgres et mode 0600
# (exigé par PostgreSQL sous Fedora/SELinux sans exposer de clé en écriture hôte).
set -eu

mkdir -p /var/lib/postgresql/certs
cp /etc/postgresql/certs-ro/postgres.crt /var/lib/postgresql/certs/postgres.crt
cp /etc/postgresql/certs-ro/postgres.key /var/lib/postgresql/certs/postgres.key
chown -R postgres:postgres /var/lib/postgresql/certs
chmod 644 /var/lib/postgresql/certs/postgres.crt
chmod 600 /var/lib/postgresql/certs/postgres.key

exec docker-entrypoint.sh "$@"
