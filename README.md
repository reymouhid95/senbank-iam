# SENBANK IAM — Plateforme Centralisée d'Identity & Access Management

Plateforme IAM bancaire complète (Projet Master 2 Cybersécurité) intégrant **OpenLDAP (LDAPS)**, **Keycloak 26 (SSO OIDC / PKCE / RBAC / MFA TOTP)**, **HashiCorp Vault (PAM)**, **Grafana + Loki + Promtail (SIEM)**, deux applications métiers SSO et un **IAM Hub Web** centralisé — durcie de bout en bout (zéro secret en clair, TLS interne, isolation réseau et conteneurs non-root).

---

## Architecture

```mermaid
flowchart LR
    User["Navigateur / Jury"] -->|HTTPS / SSO OIDC + PKCE + MFA| KC["Keycloak 26 :8443"]
    User -->|HTTP/S| Hub["IAM Hub Web :8000"]
    User -->|HTTP/S| App1["Portail Agence :8001"]
    User -->|HTTP/S + MFA| App2["Console Validation :8002"]

    Hub -->|LDAPS :636| LDAP["OpenLDAP :636"]
    Hub -->|HTTPS :8443| KC
    Hub -->|HTTPS :8200| Vault["HashiCorp Vault PAM :8200"]
    KC -->|LDAPS :636| LDAP
    KC -->|TLS verify-full| PG["PostgreSQL 16"]

    App1 -.->|logs| Promtail["Promtail (:ro)"]
    App2 -.->|logs| Promtail
    Hub -.->|logs| Promtail
    Vault -.->|audit| Promtail
    Promtail -->|tenant senbank-iam| Loki["Loki (interne)"]
    Grafana["Grafana :3000"] --> Loki
```

### Services & ports locaux (`127.0.0.1` uniquement)

| Service | Endpoint local | Réseau Docker | Rôle |
| :--- | :--- | :--- | :--- |
| **IAM Hub Web** | `http://localhost:8000` | `iam_frontend`, `iam_core` | Console web IAM unifiée (`admin_iam` + MFA / `auditeur` lecture seule) |
| **Portail Agence** | `http://localhost:8001` | `iam_frontend` | App métier 1 — SSO (`employe_agence`, `responsable_agence` ; `admin_iam` interdit) |
| **Console Validation** | `http://localhost:8002` | `iam_frontend` | App métier 2 — SSO + MFA (`responsable_agence` uniquement ; SoD strict) |
| **Keycloak 26** | `https://localhost:8443` | `iam_core`, `iam_frontend` | IdP central (`start`, HTTPS, PKCE `S256`, ROPC désactivé, Brute-Force) |
| **HashiCorp Vault** | `https://localhost:8200` | `iam_core` | Coffre PAM persistant (`file` + TLS, non-root, audit activé) |
| **OpenLDAP** | `ldaps://127.0.0.1:636` | `iam_core` | Annuaire multi-agences (`dc=banque,dc=sn`, mots de passe `{SSHA}`) |
| **phpLDAPadmin** | `https://localhost:8444` | `iam_core` | Administration LDAP sur HTTPS / LDAPS |
| **Grafana / Loki** | `http://127.0.0.1:3000` | `iam_frontend`, `iam_monitoring` | SIEM centralisé (Loki interne uniquement, `auth_enabled: true`, rétention 90j) |

---

## Mesures de durcissement appliquées

- **Zéro secret en clair dans le dépôt** : `.env`, `secrets/`, `certs/`, `vault/data/`, `logs/` et `reports/` ignorés par Git ; `ldap/bootstrap.ldif` verrouillé en `{SSHA}` aléatoire ; secrets montés en lecture seule (`:ro,z`).
- **Chiffrement de bout en bout** : PKI locale conforme RFC 5280 (`VERIFY_X509_STRICT`), LDAPS `636`, PostgreSQL `sslmode=verify-full`, Keycloak & Vault HTTPS.
- **Auth & autorisation strictes** : OIDC avec `state` + `nonce` + PKCE `S256` (cookie signé HMAC `HttpOnly`/`SameSite=Lax`/`Secure`), vérification `aud`/`iss`/`azp` + révocation active (`userinfo`), séparation des tâches (**SoD**) évaluée avant les rôles autorisés, échappement anti-XSS & anti-CSRF.
- **Durcissement conteneurs** : `USER 10001:10001`, `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, 3 réseaux Docker segmentés (`iam_frontend`, `iam_core`, `iam_monitoring`), dépendances Python épinglées.

---

## Scénarios & contrôles vérifiés

| Domaine | Implémentation & preuve |
| :--- | :--- |
| **Annuaire centralisé** | OpenLDAP multi-agences (`dc=banque,dc=sn`) en **LDAPS 636** avec mots de passe `{SSHA}` |
| **SSO & Fédération** | Keycloak 26 (`start` HTTPS) fédéré LDAPS + 3 clients OIDC (**PKCE `S256`**, `ROPC=off`, `aud`/`iss`/`azp`) |
| **RBAC & SoD** | Séparation des tâches évaluée en priorité (`admin_iam` interdit sur apps métiers ; `employe_agence` bloqué sur Validation) |
| **MFA TOTP** | Enrôlement dynamique sur tous les comptes privilégiés + vérification MFA sur `console-validation` & actions `admin_iam` |
| **Cycle de vie JML** | `provision.py` (allowlist + `{SSHA}` + `UPDATE_PASSWORD`), mutation RBAC sans cumul, `deprovision.py` anti-TOCTOU |
| **Coffre-fort PAM** | HashiCorp Vault (`file` + TLS, non-root), moteur `pam/` KV v2, politiques moindre privilège, rotation & audit |
| **SIEM & Audit** | Loki (`auth_enabled: true`, rétention 90j) + Promtail (`:ro`) + Grafana + `audit_iam.py` (orphelins, SoD, locaux, MFA) |
| **Conformité & CI** | `scripts/test_security.py` (**8/8 PASS**) + GitHub Actions (syntaxe, hygiène secrets/LDIF, `pip-audit` **0 CVE**) |

---

## Démarrage rapide (local) & déploiement VPS

> Pour un **déploiement distant 24/7 en HTTPS Let's Encrypt** sur VPS Ubuntu (Azure for Students, DigitalOcean, Hetzner), voir le guide dédié **[DEPLOY_VPS.md](./DEPLOY_VPS.md)** (`compose.prod.yml` + `deploy/Caddyfile`).

### 1. Générer la PKI locale et les secrets aléatoires
```bash
git clone https://github.com/reymouhid95/senbank-iam.git
cd senbank-iam
chmod +x scripts/*.sh
./scripts/init_local_pki.sh
cp .env.example .env
```
*(Pour un test local navigateur sur `http://localhost:8000-8002`, définir `APP_ENV=development` et `http://localhost:8000|8001|8002` dans `.env`.)*

### 2. Démarrer la stack et initialiser Vault
```bash
docker compose up -d --build

# Initialiser et desceller Vault (conserver Unseal Key & Token hors dépôt)
docker compose exec vault vault operator init -ca-cert=/vault/certs/ca.crt -key-shares=1 -key-threshold=1
docker compose exec vault vault operator unseal -ca-cert=/vault/certs/ca.crt

# Enregistrer le jeton Vault dans secrets/vault_token (coller le token, Entrée, Ctrl+D)
cat > secrets/vault_token
chmod 644 secrets/vault_token
docker compose restart iam-hub
```

### 3. Configurer Keycloak, Vault PAM et les comptes de démonstration
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r scripts/requirements.txt

# Initialise Realm senbank, LDAPS, rôles RBAC, clients OIDC, MFA et coffre PAM
python3 scripts/setup_platform.py

# Définir les mots de passe de démo dans OpenLDAP ({SSHA}, hors historique shell)
python3 scripts/set_ldap_password.py adm.oury
python3 scripts/set_ldap_password.py aud.ndeye
python3 scripts/set_ldap_password.py awa.ndiaye
python3 scripts/set_ldap_password.py ibrahima.sow
```

### 4. Tester les scénarios IAM (Web & CLI)
1. Accepter la CA locale une fois sur `https://localhost:8443` *(ou importer `certs/ca/ca.crt`)*.
2. Ouvrir **`http://localhost:8000`** et se connecter en SSO avec `adm.oury` *(enrôlement MFA TOTP → accès complet)* ou `aud.ndeye` *(lecture seule)*.
3. Tester les scénarios automatisés en CLI :
   ```bash
   python3 scripts/provision.py      # Joiner (allowlist + {SSHA} aléatoire + UPDATE_PASSWORD)
   python3 scripts/deprovision.py    # Leaver (désactivation Keycloak -> révocation sessions -> verrouillage LDAP)
   python3 scripts/audit_iam.py      # Audit orphelins, conflits SoD, comptes locaux, MFA + anti-CSV-injection
   python3 scripts/test_security.py  # Suite de tests de sécurité reproductibles
   ```

---

## Structure du dépôt

```text
├── apps/
│   ├── bank-app/          # Portail Agence (:8001) & Console Validation (:8002) — FastAPI OIDC/PKCE/SoD
│   └── iam-hub/           # Console web IAM centralisée (:8000) — FastAPI + Tailwind UI
├── data/                  # Référentiel RH et flux Joiner/Leaver (CSV sans mot de passe)
├── deploy/Caddyfile       # Reverse proxy HTTPS Let's Encrypt (déploiement VPS)
├── ldap/bootstrap.ldif    # Arborescence OpenLDAP initiale (mots de passe {SSHA} uniques)
├── monitoring/            # Configurations Loki (multi-tenant + rétention 90j), Promtail & Grafana
├── scripts/               # PKI/secrets, setup Keycloak/Vault, Joiner/Leaver/Audit/Tests, reset LDAP
├── vault/config/vault.hcl # Configuration HashiCorp Vault (TLS + stockage file persistant)
├── .github/workflows/     # CI sécurité (syntaxe Python, hygiène secrets/LDIF, pip-audit)
├── compose.yml            # Orchestration Docker Compose durcie (11 services, 3 réseaux)
├── compose.prod.yml       # Overlay production HTTPS (Caddy + xforwarded + APP_ENV=production)
├── DEPLOY_VPS.md          # Guide de déploiement VPS en 5 étapes
└── .env.example           # Modèle de variables d'environnement sans secret
```
