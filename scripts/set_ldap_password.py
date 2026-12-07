#!/usr/bin/env python3
"""Définit ou réinitialise le mot de passe d'un utilisateur OpenLDAP en LDAPS (hachage {SSHA}).
Usage : python3 scripts/set_ldap_password.py <uid>  (ex. adm.oury, awa.ndiaye, ibrahima.sow)
"""

import getpass
import sys

from ldap3 import MODIFY_REPLACE
from ldap3.utils.conv import escape_filter_chars

from common import BASE_DN, create_ldap_connection, hash_ssha, load_env, write_audit_log


def main():
    if len(sys.argv) != 2:
        print("Usage : python3 scripts/set_ldap_password.py <uid>")
        print("Exemples : adm.oury | aud.ndeye | awa.ndiaye | ibrahima.sow")
        sys.exit(1)

    uid = sys.argv[1].strip().lower()
    env = load_env()
    conn = create_ldap_connection(env)
    try:
        if not conn.search(BASE_DN, f"(uid={escape_filter_chars(uid)})", attributes=["uid"]):
            print(f"[ERREUR] Utilisateur '{uid}' introuvable dans OpenLDAP.")
            sys.exit(1)
        user_dn = conn.entries[0].entry_dn

        pw1 = getpass.getpass(f"Nouveau mot de passe pour {uid} (12+ car., majuscule, chiffre, spécial) : ")
        pw2 = getpass.getpass("Confirmer le mot de passe : ")
        if pw1 != pw2:
            print("[ERREUR] Les mots de passe ne correspondent pas.")
            sys.exit(1)
        if len(pw1) < 12:
            print("[ERREUR] Le mot de passe doit contenir au moins 12 caractères.")
            sys.exit(1)

        if not conn.modify(user_dn, {"userPassword": [(MODIFY_REPLACE, [hash_ssha(pw1)])]}):
            print(f"[ERREUR] Échec modification LDAP : {conn.result.get('description')}")
            sys.exit(1)

        write_audit_log("PASSWORD_RESET", uid, "SUCCESS", "Mot de passe mis à jour dans OpenLDAP ({SSHA})")
        print(f"[OK] Mot de passe mis à jour dans OpenLDAP ({{SSHA}}) pour '{uid}' ({user_dn}).")
    finally:
        conn.unbind()


if __name__ == "__main__":
    main()
