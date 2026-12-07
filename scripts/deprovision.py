#!/usr/bin/env python3
"""Déprovisionnement automatisé durci (Leaver) depuis data/rh_departs.csv :
1. Désactivation IMMÉDIATE dans Keycloak avant révocation des sessions (anti-TOCTOU)
2. Révocation des sessions actives et des consentements/jetons offline Keycloak
3. Retrait vérifié de tous les groupes OpenLDAP et verrouillage {SSHA} aléatoire."""

import csv
import secrets
import sys
from urllib.parse import quote

import requests
from ldap3 import MODIFY_DELETE, MODIFY_REPLACE
from ldap3.utils.conv import escape_filter_chars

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


def main():
    csv_path = BASE_DIR / "data" / "rh_departs.csv"
    conn = create_ldap_connection(ENV)
    token = kc_admin_token(KC_URL, ENV)
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
    errors: list[str] = []

    try:
        with open(csv_path, encoding="utf-8") as f:
            for row in csv.DictReader(f):
                uid = row["uid"].strip()
                motif = row["motif"].strip()
                if not uid:
                    continue

                # 1. Désactiver le compte Keycloak AVANT de révoquer les sessions (ferme la fenêtre TOCTOU)
                users_resp = requests.get(
                    f"{KC_URL}/admin/realms/{REALM}/users",
                    params={"username": uid, "exact": "true"},
                    headers=headers,
                    verify=CA_BUNDLE,
                    timeout=10,
                )
                users_resp.raise_for_status()
                users = users_resp.json()
                if users:
                    kc_id = quote(str(users[0]["id"]), safe="")
                    requests.put(
                        f"{KC_URL}/admin/realms/{REALM}/users/{kc_id}",
                        headers=headers,
                        json={"enabled": False},
                        verify=CA_BUNDLE,
                        timeout=10,
                    ).raise_for_status()
                    requests.post(
                        f"{KC_URL}/admin/realms/{REALM}/users/{kc_id}/logout",
                        headers=headers,
                        verify=CA_BUNDLE,
                        timeout=10,
                    ).raise_for_status()

                    # Révoquer également tous les consentements / jetons offline
                    consents_resp = requests.get(
                        f"{KC_URL}/admin/realms/{REALM}/users/{kc_id}/consents",
                        headers=headers,
                        verify=CA_BUNDLE,
                        timeout=10,
                    )
                    consents_resp.raise_for_status()
                    for consent in consents_resp.json():
                        cid = quote(str(consent.get("clientId", "")), safe="")
                        if cid:
                            requests.delete(
                                f"{KC_URL}/admin/realms/{REALM}/users/{kc_id}/consents/{cid}",
                                headers=headers,
                                verify=CA_BUNDLE,
                                timeout=10,
                            ).raise_for_status()
                    print(f"[OK] Keycloak : compte {uid} désactivé, sessions et jetons offline révoqués.")
                else:
                    print(f"[INFO] {uid} non trouvé dans Keycloak.")

                # 2. Retirer des groupes LDAP et verrouiller le mot de passe avec contrôle d'erreur strict
                safe_uid = escape_filter_chars(uid)
                if conn.search(BASE_DN, f"(uid={safe_uid})", attributes=["uid"]):
                    user_dn = conn.entries[0].entry_dn
                    safe_dn = escape_filter_chars(user_dn)
                    conn.search(f"ou=Groupes,{BASE_DN}", f"(member={safe_dn})", attributes=["cn"])
                    group_entries = list(conn.entries)
                    for g in group_entries:
                        if not conn.modify(g.entry_dn, {"member": [(MODIFY_DELETE, [user_dn])]}):
                            err = f"Échec retrait groupe {g.entry_dn} pour {uid}: {conn.result.get('description')}"
                            errors.append(err)
                            print(f"[ERREUR] {err}")

                    locked_hash = hash_ssha("LOCKED_" + secrets.token_hex(32))
                    if not conn.modify(user_dn, {"userPassword": [(MODIFY_REPLACE, [locked_hash])]}):
                        err = f"Échec verrouillage mot de passe LDAP pour {uid}: {conn.result.get('description')}"
                        errors.append(err)
                        print(f"[ERREUR] {err}")
                    else:
                        print(f"[OK] OpenLDAP : {uid} retiré des groupes et mot de passe révoqué.")

                status = "ERROR" if errors else "SUCCESS"
                write_audit_log(
                    "DEPROVISION",
                    uid,
                    status,
                    f"Compte désactivé, sessions/consents révoqués et LDAP verrouillé (Motif: {motif})",
                )
    finally:
        conn.unbind()

    if errors:
        print(f"[ERREUR] Déprovisionnement terminé avec {len(errors)} erreur(s).")
        sys.exit(1)


if __name__ == "__main__":
    main()
