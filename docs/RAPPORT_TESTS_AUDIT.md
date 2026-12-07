# Rapport d'Audit des Habilitations & Tests de Sécurité — SENBANK IAM

> **Projet 1 — Master 2 Cybersécurité (SWISS UMEF · 2026–2027)**  
> **Encadrant** : Prof. M. KALTAMBA Issiaga  
> **Plateforme** : `senbank-iam` (OpenLDAP LDAPS · Keycloak 26 · HashiCorp Vault PAM · Loki/Grafana · IAM Hub Web)

---

## 1. Synthèse de la couverture du cahier des charges (10/10)

| # | Travail demandé | Implémentation SENBANK IAM | Statut |
| :-: | :--- | :--- | :-: |
| 1 | Architecture IAM centralisée | [docs/architecture-senbank-iam.png](./architecture-senbank-iam.png) · 3 réseaux Docker segmentés (`iam_frontend`, `iam_core`, `iam_monitoring`) + PKI locale RFC 5280 | ✅ |
| 2 | Annuaire LDAP centralisé | OpenLDAP multi-agences (`dc=banque,dc=sn`, OUs Dakar-Plateau, Almadies, Thiès, Admins) en **LDAPS 636** + phpLDAPadmin HTTPS (`8444`) | ✅ |
| 3 | Automatisation création & suppression | `scripts/provision.py` (Joiner allowlist + `{SSHA}` + `UPDATE_PASSWORD`), `scripts/deprovision.py` (Leaver anti-TOCTOU) + interface Web JML | ✅ |
| 4 | Rôles employés, responsables & admins | 4 rôles RBAC (`employe_agence`, `responsable_agence`, `admin_iam`, `auditeur`) + matrice **SoD** prioritaire | ✅ |
| 5 | Authentification multifacteur (MFA) | MFA **TOTP** imposé dynamiquement sur tous les comptes privilégiés + exigé sur `console-validation` et actions `admin_iam` | ✅ |
| 6 | Mécanisme SSO | Keycloak 26 (`start` HTTPS) + 3 clients OIDC durcis (`portail-agence`, `console-validation`, `iam-hub`) avec PKCE `S256`, `state`, `nonce`, Single Logout | ✅ |
| 7 | Gestion des comptes privilégiés (PAM) | HashiCorp Vault 1.18 (`storage "file"` + TLS, non-root), moteur KV v2 `pam/`, politiques ACL moindre privilège, rotation & audit | ✅ |
| 8 | Centralisation des journaux | Promtail (`:ro,z`) → Loki (`auth_enabled: true`, tenant `senbank-iam`, rétention 90j) → Grafana + vue SIEM dans le Hub | ✅ |
| 9 | Audit des habilitations | `scripts/audit_iam.py` (orphelins/inactifs RH, matrice SoD, comptes locaux non fédérés, MFA manquant, anti-CSV-injection) | ✅ |
| 10 | Tests d'accès non autorisés | `scripts/test_security.py` (**8/8 PASS**) + suite interactive dans l'onglet *Conformité & SIEM* du Hub | ✅ |

---

## 2. Résultats de l'audit automatisé des habilitations (`scripts/audit_iam.py`)

Exécuté en temps réel sur **LDAPS (`636`)** et **Keycloak HTTPS (`8443`)** face au référentiel RH (`data/rh_reference.csv`) :

| Sévérité | Compte (`uid`) | Type d'anomalie | Constat détecté | Action recommandée |
| :--- | :--- | :--- | :--- | :--- |
| **CRITIQUE** | `moussa.ba` | `COMPTE_ORPHELIN` | Compte actif absent du référentiel RH (`['admins_iam', 'employes_agence']`) | Révocation immédiate (Leaver) |
| **CRITIQUE** | `moussa.ba` | `CONFLIT_SOD` | Cumul interdit IT + Métier (`admins_iam` + `employes_agence`) | Retrait immédiat du groupe en conflit |
| **HAUTE** | `moussa.ba` | `MFA_NON_ENROLE` | Compte sensible sans facteur TOTP actif | Désactivation / enrôlement TOTP |
| **HAUTE** | `ibrahima.sow` | `MFA_NON_ENROLE` | Compte `responsables_agence` sans facteur TOTP avant 1ʳᵉ connexion | Enrôlement TOTP forcé (`CONFIGURE_TOTP`) |
| **HAUTE** | `adm.oury` | `MFA_NON_ENROLE` | Compte `admins_iam` sans facteur TOTP avant 1ʳᵉ connexion | Enrôlement TOTP forcé (vérifié au login) |
| **HAUTE** | `aud.ndeye` | `MFA_NON_ENROLE` | Compte `auditeurs` sans facteur TOTP avant 1ʳᵉ connexion | Enrôlement TOTP forcé (`CONFIGURE_TOTP`) |

Les rapports exportés (`reports/audit_habilitations.json` et `.csv`) sont protégés contre l'injection de formules CSV (`=`, `+`, `-`, `@`) et exclus de Git par `.gitignore`.

---

## 3. Résultats des tests de sécurité (`scripts/test_security.py` — 8/8 PASS)

| ID | Scénario testé | Attendu | Obtenu | Statut |
| :-: | :--- | :---: | :---: | :-: |
| **T1** | Accès anonyme bloqué sur Portail Agence (`GET /api/protected`) | `401` | `401` | **PASS** |
| **T2_ROPC** | Flux ROPC (`grant_type=password`) refusé sur client web `portail-agence` | `400` | `400` | **PASS** |
| **T3** | Compte déprovisionné (`fatou.diop`) désactivé dans Keycloak | `True` | `True` | **PASS** |
| **T3b** | Tentative d'authentification rejetée pour `fatou.diop` | `400/401` | `400` | **PASS** |
| **T4a** | Protection anti-brute-force active sur le realm (`failureFactor <= 5`) | `True` | `True` | **PASS** |
| **T4b** | API Keycloak `attack-detection/brute-force` opérationnelle | `200` | `200` | **PASS** |
| **T5** | Accès non autorisé au coffre-fort Vault PAM (`pam/core-banking-db`) bloqué | `403` | `403` | **PASS** |
| **T6** | Accès anonyme bloqué sur Console Validation (`GET /api/protected`) | `401` | `401` | **PASS** |

---

## 4. Durcissement sécurité & validation CI/CD

Un audit de sécurité complet (code applicatif, supply-chain Docker/Python, secrets, protocoles) a été conduit et **100 % des 25 constats** ont été remédiés :
- **Secrets** : zéro mot de passe ou jeton en clair dans le dépôt ; génération aléatoire `init_local_pki.sh`, montages `:ro,z`, hachage OpenLDAP `{SSHA}`.
- **Cryptographie & transport** : PKI locale conforme RFC 5280 (`VERIFY_X509_STRICT`), LDAPS `636`, PostgreSQL `sslmode=verify-full`, Keycloak & Vault HTTPS.
- **Sécurité applicative** : OIDC + PKCE `S256` + `state` + `nonce`, validation JWT complète (`RS256`, `aud`, `iss`, `azp`, `userinfo`), SoD prioritaire, anti-XSS, anti-CSRF (`Origin` + `X-Requested-With`), échappement LDAP (`escape_rdn` / `escape_filter_chars`), anti-TOCTOU au déprovisionnement.
- **Chaîne logicielle (CI GitHub Actions)** : workflow `.github/workflows/security.yml` validé au vert (**`pip-audit` : 0 CVE connue** sur toutes les dépendances Python).
