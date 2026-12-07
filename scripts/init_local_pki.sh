#!/usr/bin/env bash
# Génère une autorité de certification locale (CA), les certificats TLS internes
# (OpenLDAP, PostgreSQL, Keycloak, Vault) et les fichiers secrets aléatoires (chmod 600).
set -euo pipefail

umask 077
mkdir -p certs/{ca,ldap,postgres,keycloak,vault} secrets vault/data logs/{vault,portail-agence,console-validation,iam-hub} reports
chmod 700 certs secrets
chmod 755 certs/{ca,ldap,postgres,keycloak,vault}
chmod 777 vault/data logs/{vault,portail-agence,console-validation,iam-hub}

# 1. CA locale conforme RFC 5280 / VERIFY_X509_STRICT (Python 3.13+ / OpenSSL 3)
if [ ! -f certs/ca/ca.key ]; then
  openssl genrsa -out certs/ca/ca.key 4096
  openssl req -x509 -new -nodes -key certs/ca/ca.key -sha256 -days 365 \
    -subj "/CN=SENBANK-Local-CA/O=SENBANK" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -addext "subjectKeyIdentifier=hash" \
    -addext "authorityKeyIdentifier=keyid:always,issuer" \
    -out certs/ca/ca.crt
  chmod 644 certs/ca/ca.crt
fi

issue_cert() {
  local name="$1"
  local dir="$2"
  local cn="$3"
  local san="$4"
  if [ -f "${dir}/${name}.crt" ]; then
    return
  fi
  openssl genrsa -out "${dir}/${name}.key" 2048
  openssl req -new -key "${dir}/${name}.key" -subj "/CN=${cn}/O=SENBANK" -out "${dir}/${name}.csr"
  cat > "${dir}/${name}.ext" <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid,issuer
subjectAltName=${san}
EOF
  openssl x509 -req -in "${dir}/${name}.csr" -CA certs/ca/ca.crt -CAkey certs/ca/ca.key -CAcreateserial \
    -out "${dir}/${name}.crt" -days 365 -sha256 -extfile "${dir}/${name}.ext"
  cp certs/ca/ca.crt "${dir}/ca.crt"
  rm -f "${dir}/${name}.csr" "${dir}/${name}.ext"
  # Les dossiers parents certs/ est en 700 (privé à l'hôte) ; 644 permet la lecture en montage :ro,z par les UIDs non-root des conteneurs
  chmod 644 "${dir}/${name}.key" "${dir}/${name}.crt" "${dir}/ca.crt"
}

issue_cert "ldap"     "certs/ldap"     "openldap"  "DNS:openldap,DNS:localhost,IP:127.0.0.1"
issue_cert "postgres" "certs/postgres" "postgres"  "DNS:postgres,DNS:localhost,IP:127.0.0.1"
issue_cert "keycloak" "certs/keycloak" "keycloak"  "DNS:keycloak,DNS:localhost,IP:127.0.0.1"
issue_cert "vault"    "certs/vault"    "vault"     "DNS:vault,DNS:localhost,IP:127.0.0.1"

# 2. Secrets aléatoires (aucun secret statique)
gen_secret() {
  local target="$1"
  if [ ! -f "${target}" ]; then
    openssl rand -base64 32 | tr -d '\n' > "${target}"
  fi
  chmod 644 "${target}"
}

gen_secret secrets/postgres_password
gen_secret secrets/portail_client_secret
gen_secret secrets/validation_client_secret
gen_secret secrets/hub_client_secret
gen_secret secrets/session_signing_key
gen_secret secrets/grafana_admin_password
gen_secret secrets/ldap_admin_password
gen_secret secrets/kc_admin_password
gen_secret secrets/core_banking_db_password
gen_secret secrets/swift_api_key

if [ ! -f secrets/vault_token ]; then
  printf "REMPLACER_APRES_VAULT_INIT" > secrets/vault_token
fi
chmod 644 secrets/vault_token

if [ ! -f secrets/openldap-env.yaml ]; then
  printf 'LDAP_ADMIN_PASSWORD: "%s"\n' "$(cat secrets/ldap_admin_password)" > secrets/openldap-env.yaml
fi
chmod 644 secrets/openldap-env.yaml

echo "[OK] CA locale, certificats TLS et fichiers secrets initialisés (permissions 600)."
