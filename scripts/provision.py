#!/usr/bin/env python3
"""Provisionnement automatisé durci (Joiner) depuis data/rh_arrivees.csv
vers OpenLDAP (LDAPS + SSHA + échappement DN/filtres) + synchronisation Keycloak
avec renouvellement de mot de passe obligatoire et MFA pour profils privilégiés."""

import argparse
import csv
import re
import secrets
from urllib.parse import quote

import requests
from ldap3 import MODIFY_ADD
from ldap3.utils.conv import escape_filter_chars
from ldap3.utils.dn import escape_rdn

from common import (
    BASE_DIR,
    BASE_DN,
    REALM,
    create_ldap_connection,
    get_ca_bundle,
    hash_ssha,
    kc_admin_token,
    load_env,
    validate_endpoint_url,
    write_audit_log,
)

ENV = load_env()
CA_BUNDLE = get_ca_bundle(ENV)
KC_URL = validate_endpoint_url(ENV.get("KC_URL", "https://localhost:8443"), "KC_URL", ENV)

UID_PATTERN = re.compile(r"^[a-z0-9][a-z0-9._-]{1,62}$")
ALLOWED_AGENCES = {"Dakar-Plateau", "Almadies", "Thies"}
STANDARD_GROUPS = {"employes_agence"}
PRIVILEGED_GROUPS = {"responsables_agence"}


def _generate_temp_password() -> str:
    """Génère un mot de passe temporaire aléatoire conforme à la politique Keycloak."""
    return f"Sn!9{secrets.token_urlsafe(16)}Aa"


def main(allow_privileged: bool = False):
    csv_path = BASE_DIR / "data" / "rh_arrivees.csv"
    allowed_groups = STANDARD_GROUPS | (PRIVILEGED_GROUPS if allow_privileged else set())
    provisioned_users: list[tuple[str, str]] = []

    conn = create_ldap_connection(ENV)
    try:
        with open(csv_path, encoding="utf-8") as f:
            for row in csv.DictReader(f):
                uid = row["uid"].strip().lower()
                agence = row["agence"].strip()
                group = row["role_groupe"].strip()

                if not UID_PATTERN.match(uid):
                    print(f"[REJET] UID invalide ignoré : {uid!r}")
                    write_audit_log("PROVISION", uid, "REJECTED", "Format UID invalide")
                    continue

                if agence not in ALLOWED_AGENCES:
                    print(f"[REJET] Agence non autorisée pour {uid} : {agence!r}")
                    write_audit_log("PROVISION", uid, "REJECTED", f"Agence non autorisée: {agence}")
                    continue

                if group not in allowed_groups:
                    print(
                        f"[REJET] Groupe '{group}' refusé en provisionnement CSV automatique pour {uid} "
                        "(validation manuelle / --allow-privileged requise)."
                    )
                    write_audit_log("PROVISION", uid, "REJECTED", f"Escalade de groupe refusée: {group}")
                    continue

                safe_uid_filter = escape_filter_chars(uid)
                if conn.search(BASE_DN, f"(uid={safe_uid_filter})"):
                    print(f"[SKIP] {uid} existe déjà dans OpenLDAP.")
                    continue

                user_dn = f"uid={escape_rdn(uid)},ou={escape_rdn(agence)},ou=Agences,{BASE_DN}"
                temp_password = _generate_temp_password()
                attrs = {
                    "cn": f"{row['prenom'].strip()} {row['nom'].strip()}",
                    "sn": row["nom"].strip(),
                    "givenName": row["prenom"].strip(),
                    "mail": row["email"].strip(),
                    "employeeNumber": row["matricule"].strip(),
                    "userPassword": hash_ssha(temp_password),
                }
                if not conn.add(user_dn, ["inetOrgPerson"], attrs):
                    print(f"[ERREUR] Échec création {uid} : {conn.result.get('description')}")
                    write_audit_log("PROVISION", uid, "ERROR", str(conn.result.get("description")))
                    continue

                group_dn = f"cn={escape_rdn(group)},ou=Groupes,{BASE_DN}"
                if not conn.modify(group_dn, {"member": [(MODIFY_ADD, [user_dn])]}):
                    print(f"[ERREUR] Échec ajout groupe {group} pour {uid} : {conn.result.get('description')}")
                    write_audit_log("PROVISION", uid, "ERROR", f"Échec ajout groupe {group}")
                    continue

                provisioned_users.append((uid, group))
                print(
                    f"[OK] Compte provisionné : {uid} (Agence={agence}, Groupe={group}) — "
                    "mot de passe temporaire aléatoire haché {SSHA} (remettre hors bande)."
                )
                write_audit_log("PROVISION", uid, "SUCCESS", f"Créé dans {agence} et ajouté à {group}")
    finally:
        conn.unbind()

    if not provisioned_users:
        return

    # Déclencher la synchronisation Keycloak puis imposer UPDATE_PASSWORD (+ CONFIGURE_TOTP si privilégié)
    token = kc_admin_token(KC_URL, ENV)
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
    comps_resp = requests.get(
        f"{KC_URL}/admin/realms/{REALM}/components?type=org.keycloak.storage.UserStorageProvider",
        headers=headers,
        verify=CA_BUNDLE,
        timeout=10,
    )
    comps_resp.raise_for_status()
    for c in comps_resp.json():
        if c["name"] == "openldap-senbank":
            r = requests.post(
                f"{KC_URL}/admin/realms/{REALM}/user-storage/{c['id']}/sync?action=triggerFullSync",
                headers=headers,
                verify=CA_BUNDLE,
                timeout=15,
            )
            r.raise_for_status()
            print(f"[OK] Sync Keycloak : {r.json().get('status', 'OK')}")

    for uid, group in provisioned_users:
        users_resp = requests.get(
            f"{KC_URL}/admin/realms/{REALM}/users",
            params={"username": uid, "exact": "true"},
            headers=headers,
            verify=CA_BUNDLE,
            timeout=10,
        )
        users_resp.raise_for_status()
        users = users_resp.json()
        if not users:
            print(f"[AVERTISSEMENT] {uid} introuvable dans Keycloak après sync.")
            continue
        kc_user = users[0]
        kc_id = quote(str(kc_user["id"]), safe="")
        actions = set(kc_user.get("requiredActions", [])) | {"UPDATE_PASSWORD"}
        if group in PRIVILEGED_GROUPS:
            actions.add("CONFIGURE_TOTP")
        requests.put(
            f"{KC_URL}/admin/realms/{REALM}/users/{kc_id}",
            headers=headers,
            json={"requiredActions": sorted(actions)},
            verify=CA_BUNDLE,
            timeout=10,
        ).raise_for_status()
        print(f"[OK] Actions obligatoires imposées sur {uid} : {sorted(actions)}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Provisionnement IAM durci (SENBANK)")
    parser.add_argument(
        "--allow-privileged",
        action="store_true",
        help="Autoriser explicitement les rôles responsables_agence après revue managériale",
    )
    args = parser.parse_args()
    main(allow_privileged=args.allow_privileged)
