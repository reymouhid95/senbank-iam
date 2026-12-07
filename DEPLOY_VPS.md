# Déploiement VPS Production — SENBANK IAM (HTTPS Let's Encrypt)

Guide concis pour déployer la plateforme sur un VPS **Ubuntu 24.04 (`x86_64`)** (Azure for Students, DigitalOcean, Hetzner, OVH) avec **HTTPS Let's Encrypt automatique** via Caddy — **sans nom de domaine payant** (via `sslip.io`) ou avec ton propre domaine.

---

## Architecture réseau exposée

- **Ports ouverts sur Internet** : uniquement **`80/tcp`** (challenge ACME), **`443/tcp`** (Caddy HTTPS) et **`22/tcp`** (SSH par clé).
- **Services strictement internes (`127.0.0.1` / Docker)** : OpenLDAP (`636`), PostgreSQL (`5432`), Vault (`8200`), Loki (`3100`), phpLDAPadmin (`8444`), Grafana (`3000`).
- **4 sous-domaines HTTPS publiés** :
  - `https://hub.<PUBLIC_DOMAIN>` → **IAM Hub Web** (`admin_iam` + MFA / `auditeur` lecture seule)
  - `https://sso.<PUBLIC_DOMAIN>` → **Keycloak 26** (`realm senbank`)
  - `https://portail.<PUBLIC_DOMAIN>` → **Portail Agence** (SSO OIDC + PKCE)
  - `https://validation.<PUBLIC_DOMAIN>` → **Console Validation Virements** (SSO + SoD + MFA)

---

## Déploiement en 5 étapes

### 1. Préparer le VPS (Docker + UFW)
```bash
sudo apt update && sudo apt install -y git python3-venv openssl ufw ca-certificates curl
curl -fsSL https://get.docker.com | sudo sh
sudo usermod -aG docker "$USER" && newgrp docker

sudo ufw allow OpenSSH
sudo ufw allow 80/tcp
sudo ufw allow 443/tcp
sudo ufw --force enable
```
*(Si ton VPS est en architecture **ARM64** comme Oracle Ampere, ajoute `sudo apt install -y qemu-user-static` avant de démarrer Docker.)*

### 2. Cloner le dépôt et initialiser la PKI interne & les secrets
```bash
git clone https://github.com/reymouhid95/senbank-iam.git
cd senbank-iam
chmod +x scripts/*.sh
./scripts/init_local_pki.sh
cp .env.example .env
```

### 3. Configurer `PUBLIC_DOMAIN` dans `.env`
Remplace `<IP_TIRETS>` par l'IP publique de ton VPS avec des tirets (ex. IP `203.0.113.10` → `203-0-113-10.sslip.io`), ou utilise ton domaine (ex. `senbank-iam.me`) :

```bash
PUBLIC_DOMAIN="203-0-113-10.sslip.io"
cat >> .env <<EOF
PUBLIC_DOMAIN=${PUBLIC_DOMAIN}
HUB_ORIGIN=https://hub.${PUBLIC_DOMAIN}
HUB_REDIRECT_URI=https://hub.${PUBLIC_DOMAIN}/callback
PORTAIL_ORIGIN=https://portail.${PUBLIC_DOMAIN}
PORTAIL_REDIRECT_URI=https://portail.${PUBLIC_DOMAIN}/callback
VALIDATION_ORIGIN=https://validation.${PUBLIC_DOMAIN}
VALIDATION_REDIRECT_URI=https://validation.${PUBLIC_DOMAIN}/callback
EOF
```

### 4. Démarrer la stack en mode production et initialiser Vault
```bash
docker compose -f compose.yml -f compose.prod.yml up -d --build

# Initialiser et desceller Vault (conserver Unseal Key & Root Token hors serveur)
docker compose exec vault vault operator init -ca-cert=/vault/certs/ca.crt -key-shares=1 -key-threshold=1
docker compose exec vault vault operator unseal -ca-cert=/vault/certs/ca.crt

# Enregistrer le jeton Vault dans secrets/vault_token (coller, Entrée, Ctrl+D)
cat > secrets/vault_token
chmod 644 secrets/vault_token
docker compose -f compose.yml -f compose.prod.yml restart iam-hub
```

### 5. Initialiser Keycloak, Vault PAM et les comptes de démonstration
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r scripts/requirements.txt

python3 scripts/setup_platform.py

# Définir les mots de passe des comptes de test (hors dépôt et hors historique)
python3 scripts/set_ldap_password.py adm.oury
python3 scripts/set_ldap_password.py aud.ndeye
python3 scripts/set_ldap_password.py awa.ndiaye
python3 scripts/set_ldap_password.py ibrahima.sow

# Vérifier les 8 contrôles de sécurité automatisés
python3 scripts/test_security.py
```

La plateforme est prête sur **`https://hub.<PUBLIC_DOMAIN>`** avec certificats Let's Encrypt valides (cadenas HTTPS vert).

> **Accès ponctuel aux consoles internes (Grafana / Vault / phpLDAPadmin)** : utiliser un tunnel SSH depuis ton poste (`ssh -L 3000:127.0.0.1:3000 -L 8200:127.0.0.1:8200 user@<IP_VPS>`) sans jamais ouvrir ces ports sur Internet.
