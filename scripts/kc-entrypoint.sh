#!/bin/sh
# Charge les secrets Keycloak depuis /run/secrets/* (:ro,z) avant de lancer kc.sh start
# sans aucun secret en clair dans compose.yml ni en argument CLI.
set -eu

if [ -r /run/secrets/postgres_password ]; then
  KC_DB_PASSWORD="$(cat /run/secrets/postgres_password)"
  export KC_DB_PASSWORD
fi

if [ -r /run/secrets/kc_admin_password ]; then
  KC_BOOTSTRAP_ADMIN_PASSWORD="$(cat /run/secrets/kc_admin_password)"
  export KC_BOOTSTRAP_ADMIN_PASSWORD
fi

exec /opt/keycloak/bin/kc.sh "$@"
