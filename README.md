# SENBANK IAM — Plateforme Centralisée d'Identity & Access Management

> **Projet 1 — Master 2 Cybersécurité (SWISS UMEF · 2026–2027)** · **Prof. M. KALTAMBA Issiaga**  
> Conception et déploiement d'une plateforme IAM centralisée pour une banque multi-agences (800 employés) : **OpenLDAP (LDAPS)**, **Keycloak 26 (SSO OIDC / PKCE / RBAC / MFA TOTP)**, **HashiCorp Vault (PAM)**, **Grafana + Loki + Promtail (SIEM)**, deux applications métiers SSO et une **console IAM Hub Web** — durcie de bout en bout (**0 secret en clair**, **0 CVE `pip-audit`**, **8/8 tests PASS**).

---

## Architecture technique

![Architecture de sécurité — Plateforme IAM Centralisée SENBANK](./docs/architecture-senbank-iam.png)

*(Source vectorielle éditable : [docs/architecture-senbank-iam.svg](./docs/architecture-senbank-iam.svg))*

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

## Matrice des rôles, permissions & séparation des tâches (SoD)

| Rôle RBAC (Groupe LDAP) | Comptes types | Portail Agence (`:8001`) | Console Validation (`:8002`) | IAM Hub Web (`:8000`) | Coffre Vault PAM (`pam/`) | MFA TOTP |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| **`employe_agence`** (`employes_agence`) | `awa.ndiaye`, `fatou.diop` | ✅ Autorisé | ❌ Bloqué (SoD) | ❌ Bloqué | ❌ Bloqué | Optionnel |
| **`responsable_agence`** (`responsables_agence`) | `ibrahima.sow` | ✅ Autorisé | ✅ Autorisé | ❌ Bloqué | ❌ Bloqué | **Obligatoire** |
| **`admin_iam`** (`admins_iam`) | `adm.oury` | ❌ **Interdit (SoD)** | ❌ **Interdit (SoD)** | ✅ Admin complet (JML, PAM, Tests) | ✅ Lecture & Rotation (`pam-admin-policy`) | **Obligatoire** |
| **`auditeur`** (`auditeurs`) | `aud.ndeye` | ❌ Bloqué | ❌ Bloqué | ✅ **Lecture seule** (Audit, SIEM) | 🔍 Métadonnées uniquement (`pam-auditor-policy`) | **Obligatoire** |

- **Règles SoD appliquées en priorité (Refus > Autorisation)** : tout cumul `admin_iam` + rôle métier (`employe_agence` / `responsable_agence`), `admin_iam` + `auditeur`, ou `employe_agence` + `responsable_agence` est bloqué côté applicatif (`HTTP 403`) et remonté en anomalie **CRITIQUE** par `scripts/audit_iam.py`.

---

## Couverture des livrables & contrôles vérifiés

> Détail complet des preuves d'audit, des 6 anomalies détectées (`moussa.ba` orphelin + SoD + MFA) et des **8/8 tests PASS** : **[docs/RAPPORT_TESTS_AUDIT.md](./docs/RAPPORT_TESTS_AUDIT.md)**.

| Livrable du projet | Emplacement dans le dépôt |
| :--- | :--- |
| **1. Architecture technique** | [docs/architecture-senbank-iam.png](./docs/architecture-senbank-iam.png) · [compose.yml](./compose.yml) · [compose.prod.yml](./compose.prod.yml) |
| **2. Plateforme IAM fonctionnelle** | 11 services Docker durcis (`apps/iam-hub/`, `apps/bank-app/`, OpenLDAP, Keycloak, Vault, Loki/Grafana) |
| **3. Scripts de provisionnement & déprovisionnement** | [scripts/provision.py](./scripts/provision.py) · [scripts/deprovision.py](./scripts/deprovision.py) · [scripts/setup_platform.py](./scripts/setup_platform.py) |
| **4. Matrice des rôles et permissions** | Tableau RBAC & SoD ci-dessus + contrôle temps réel dans `apps/bank-app/main.py` & `apps/iam-hub/main.py` |
| **5. Rapport de tests et d'audit** | [docs/RAPPORT_TESTS_AUDIT.md](./docs/RAPPORT_TESTS_AUDIT.md) · [scripts/audit_iam.py](./scripts/audit_iam.py) · [scripts/test_security.py](./scripts/test_security.py) |
| **6. Déploiement VPS distant (HTTPS)** | [DEPLOY_VPS.md](./DEPLOY_VPS.md) · [compose.prod.yml](./compose.prod.yml) · [deploy/Caddyfile](./deploy/Caddyfile) |

---

## Démarrage rapide (local) & déploiement VPS

> Pour un **déploiement distant 24/7 en HTTPS Let's Encrypt** sur VPS Ubuntu (Azure for Students, DigitalOcean, Hetzner), voir **[DEPLOY_VPS.md](./DEPLOY_VPS.md)**.

### 1. Générer la PKI locale (RFC 5280) et les secrets aléatoires
```bash
git clone https://github.com/reymouhid95/senbank-iam.git
cd senbank-iam
chmod +x scripts/*.sh
./scripts/init_local_pki.sh
cp .env.example .env
```
*(Pour un test local navigateur sur `http://localhost:8000-8002`, définir `APP_ENV=development` et les URLs `http://localhost:8000|8001|8002` dans `.env`.)*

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
3. Exécuter les scénarios automatisés en CLI :
   ```bash
   python3 scripts/provision.py      # Joiner (allowlist + {SSHA} aléatoire + UPDATE_PASSWORD)
   python3 scripts/deprovision.py    # Leaver (désactivation Keycloak -> révocation sessions -> verrouillage LDAP)
   python3 scripts/audit_iam.py      # Audit orphelins, conflits SoD, comptes locaux, MFA + anti-CSV-injection
   python3 scripts/test_security.py  # Suite de tests de sécurité reproductibles (8/8 PASS)
   ```

---

## Structure du dépôt

```text
├── apps/
│   ├── bank-app/          # Portail Agence (:8001) & Console Validation (:8002) — FastAPI OIDC/PKCE/SoD
│   └── iam-hub/           # Console web IAM centralisée (:8000) — FastAPI + UI moderne
├── data/                  # Référentiel RH et flux Joiner/Leaver (CSV sans mot de passe)
├── deploy/Caddyfile       # Reverse proxy HTTPS Let's Encrypt (déploiement VPS)
├── docs/                  # Schéma d'architecture (PNG/SVG) & Rapport d'audit et de tests
├── ldap/bootstrap.ldif    # Arborescence OpenLDAP initiale (mots de passe {SSHA} uniques)
├── monitoring/            # Configurations Loki (multi-tenant + rétention 90j), Promtail & Grafana
├── scripts/               # PKI/secrets, setup Keycloak/Vault, Joiner/Leaver/Audit/Tests, reset LDAP
├── vault/config/vault.hcl # Configuration HashiCorp Vault (TLS + stockage file persistant)
├── .github/workflows/     # CI sécurité (syntaxe Python, hygiène secrets/LDIF, pip-audit 0 CVE)
├── compose.yml            # Orchestration Docker Compose durcie (11 services, 3 réseaux)
├── compose.prod.yml       # Overlay production HTTPS (Caddy + xforwarded + APP_ENV=production)
├── DEPLOY_VPS.md          # Guide de déploiement VPS en 5 étapes
└── .env.example           # Modèle de variables d'environnement sans secret
```
