#!/usr/bin/env python3
"""Audit automatisé durci des habilitations (Point 9) :
1. Pagination complète des utilisateurs Keycloak
2. Détection des comptes orphelins (absents OU statut != ACTIF dans le référentiel RH)
3. Détection des comptes locaux Keycloak non fédérés LDAP
4. Matrice complète de conflits de séparation des tâches (SoD)
5. Détection des comptes privilégiés sans MFA TOTP configuré
6. Export JSON et CSV protégé contre l'injection de formules CSV."""

import csv
import json

import requests

from common import (
    BASE_DIR,
    BASE_DN,
    REALM,
    REPORTS_DIR,
    create_ldap_connection,
    get_ca_bundle,
    kc_admin_token,
    load_env,
    validate_endpoint_url,
    write_audit_log,
)

ENV = load_env()
CA_BUNDLE = get_ca_bundle(ENV)
KC_URL = validate_endpoint_url(ENV.get("KC_URL", "https://localhost:8443"), "KC_URL", ENV)

PRIVILEGED_GROUPS = {"admins_iam", "responsables_agence", "auditeurs"}
SOD_FORBIDDEN_PAIRS = [
    ("admins_iam", "employes_agence"),
    ("admins_iam", "responsables_agence"),
    ("admins_iam", "auditeurs"),
    ("employes_agence", "responsables_agence"),
]


def sanitize_csv_cell(value: str) -> str:
    """Neutralise l'injection de formules tableur (=, +, -, @, TAB, CR)."""
    text = str(value)
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


def fetch_all_kc_users(headers: dict) -> dict[str, dict]:
    """Récupère tous les utilisateurs Keycloak par pagination complète."""
    users_by_name: dict[str, dict] = {}
    first = 0
    page_size = 100
    while True:
        resp = requests.get(
            f"{KC_URL}/admin/realms/{REALM}/users",
            params={"first": first, "max": page_size},
            headers=headers,
            verify=CA_BUNDLE,
            timeout=10,
        )
        resp.raise_for_status()
        batch = resp.json()
        if not batch:
            break
        for u in batch:
            users_by_name[u["username"]] = u
        first += len(batch)
    return users_by_name


def main():
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)

    # Charger le référentiel RH (avec contrôle explicite du statut ACTIF)
    rh_users: dict[str, dict] = {}
    with open(BASE_DIR / "data" / "rh_reference.csv", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            rh_users[row["uid"].strip()] = row

    # Lire OpenLDAP via LDAPS
    conn = create_ldap_connection(ENV)
    try:
        conn.search(BASE_DN, "(objectClass=inetOrgPerson)", attributes=["uid", "cn", "mail"])
        ldap_users = {str(e.uid): {"dn": e.entry_dn, "cn": str(e.cn), "groups": []} for e in conn.entries}

        conn.search(f"ou=Groupes,{BASE_DN}", "(objectClass=groupOfNames)", attributes=["cn", "member"])
        for g in conn.entries:
            gname = str(g.cn)
            for member_dn in g.member:
                for udata in ldap_users.values():
                    if udata["dn"].lower() == str(member_dn).lower():
                        udata["groups"].append(gname)
    finally:
        conn.unbind()

    # Lire Keycloak (tous les utilisateurs paginés + MFA)
    token = kc_admin_token(KC_URL, ENV)
    headers = {"Authorization": f"Bearer {token}"}
    kc_users = fetch_all_kc_users(headers)

    findings: list[dict] = []

    # Détecter les comptes locaux Keycloak non présents dans OpenLDAP
    for username, kc_u in kc_users.items():
        if username.startswith("service-account-"):
            continue
        if username not in ldap_users and kc_u.get("enabled", True):
            findings.append({
                "uid": username,
                "severite": "HAUTE",
                "type": "COMPTE_LOCAL_NON_FEDERE",
                "detail": "Compte actif présent dans Keycloak mais absent de l'annuaire OpenLDAP.",
                "recommandation": "Supprimer ou désactiver le compte local non fédéré.",
            })

    for uid, udata in ldap_users.items():
        groups = sorted(set(udata["groups"]))
        kc_u = kc_users.get(uid, {})
        enabled = kc_u.get("enabled", True)
        rh_entry = rh_users.get(uid)
        rh_active = bool(rh_entry and rh_entry.get("statut", "").strip().upper() == "ACTIF")

        # Contrôle 1 : Compte orphelin ou inactif côté RH
        if not rh_active and enabled:
            reason = "absent du référentiel RH" if not rh_entry else f"statut RH={rh_entry.get('statut')}"
            findings.append({
                "uid": uid,
                "severite": "CRITIQUE",
                "type": "COMPTE_ORPHELIN",
                "detail": f"Compte actif non autorisé ({reason}, groupes: {groups})",
                "recommandation": "Désactiver immédiatement et révoquer toutes les sessions.",
            })

        # Contrôle 2 : Matrice complète de conflits SoD
        for role_a, role_b in SOD_FORBIDDEN_PAIRS:
            if role_a in groups and role_b in groups:
                findings.append({
                    "uid": uid,
                    "severite": "CRITIQUE",
                    "type": "CONFLIT_SOD",
                    "detail": f"Cumul interdit ({role_a} + {role_b}) dans {groups}",
                    "recommandation": "Retirer immédiatement l'un des deux groupes (séparation des tâches).",
                })

        # Contrôle 3 : Compte privilégié sans MFA OTP configuré
        if enabled and any(g in PRIVILEGED_GROUPS for g in groups) and kc_u:
            creds_resp = requests.get(
                f"{KC_URL}/admin/realms/{REALM}/users/{kc_u['id']}/credentials",
                headers=headers,
                verify=CA_BUNDLE,
                timeout=10,
            )
            creds_resp.raise_for_status()
            has_otp = any(c.get("type") == "otp" for c in creds_resp.json())
            if not has_otp:
                findings.append({
                    "uid": uid,
                    "severite": "HAUTE",
                    "type": "MFA_NON_ENROLE",
                    "detail": f"Compte sensible ({groups}) sans facteur TOTP actif.",
                    "recommandation": "Imposer l'enrôlement TOTP à la prochaine connexion.",
                })

    # Exporter JSON et CSV (avec neutralisation CSV injection)
    json_out = REPORTS_DIR / "audit_habilitations.json"
    csv_out = REPORTS_DIR / "audit_habilitations.csv"
    json_out.write_text(json.dumps(findings, indent=2, ensure_ascii=False), encoding="utf-8")

    fieldnames = ["uid", "severite", "type", "detail", "recommandation"]
    with open(csv_out, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for row in findings:
            writer.writerow({k: sanitize_csv_cell(row[k]) for k in fieldnames})

    print(f"\n=== RAPPORT D'AUDIT DES HABILITATIONS ({len(findings)} anomalies détectées) ===")
    for item in findings:
        print(f"[{item['severite']}] {item['uid']} — {item['type']} : {item['detail']}")
    print(f"\nFichiers générés :\n - {csv_out}\n - {json_out}")
    write_audit_log("AUDIT_IAM", "all_users", "COMPLETED", f"{len(findings)} anomalies détectées")


if __name__ == "__main__":
    main()
