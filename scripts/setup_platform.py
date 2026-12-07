#!/usr/bin/env python3
"""Initialise automatiquement Keycloak (Realm, LDAP TLS, SSO strict, RBAC, MFA dynamique, Brute-Force)
et HashiCorp Vault (Coffre-fort PAM + politiques + audit) sans aucun secret codé en dur."""

import sys
import time
from urllib.parse import urlparse

import requests
from common import (
    REALM,
    get_ca_bundle,
    get_secret,
    get_vault_token,
    kc_admin_token,
    load_env,
    validate_endpoint_url,
    write_audit_log,
)

ENV = load_env()
CA_BUNDLE = get_ca_bundle(ENV)
KC_URL = validate_endpoint_url(ENV.get("KC_URL", "https://localhost:8443"), "KC_URL", ENV)
VAULT_URL = validate_endpoint_url(ENV.get("VAULT_URL", "https://localhost:8200"), "VAULT_URL", ENV)
PORTAIL_ORIGIN = validate_endpoint_url(ENV.get("PORTAIL_ORIGIN", "https://localhost:8001"), "PORTAIL_ORIGIN", ENV)
VALIDATION_ORIGIN = validate_endpoint_url(
    ENV.get("VALIDATION_ORIGIN", "https://localhost:8002"), "VALIDATION_ORIGIN", ENV
)
HUB_ORIGIN = validate_endpoint_url(ENV.get("HUB_ORIGIN", "https://localhost:8000"), "HUB_ORIGIN", ENV)
PRIVILEGED_GROUPS = ("responsables_agence", "admins_iam", "auditeurs")


def wait_for_service(url: str, name: str, retries: int = 30):
    for _ in range(retries):
        try:
            r = requests.get(url, verify=CA_BUNDLE, timeout=3)
            if r.status_code < 500:
                print(f"[OK] {name} est prêt.")
                return
        except requests.RequestException:
            pass
        time.sleep(2)
    print(f"[ERREUR] {name} indisponible sur {url}")
    sys.exit(1)


def _strict_origin(url: str) -> str:
    parsed = urlparse(url)
    if parsed.scheme not in ("https", "http") or not parsed.netloc:
        raise ValueError(f"Origine OIDC invalide: {url}")
    return f"{parsed.scheme}://{parsed.netloc}"


def _ensure_audience_mapper(headers: dict, client_uuid: str, client_id: str) -> None:
    mappers = requests.get(
        f"{KC_URL}/admin/realms/{REALM}/clients/{client_uuid}/protocol-mappers/models",
        headers=headers,
        verify=CA_BUNDLE,
        timeout=10,
    )
    mappers.raise_for_status()
    if any(m.get("name") == f"aud-{client_id}" for m in mappers.json()):
        return
    payload = {
        "name": f"aud-{client_id}",
        "protocol": "openid-connect",
        "protocolMapper": "oidc-audience-mapper",
        "consentRequired": False,
        "config": {
            "included.client.audience": client_id,
            "id.token.claim": "false",
            "access.token.claim": "true",
        },
    }
    requests.post(
        f"{KC_URL}/admin/realms/{REALM}/clients/{client_uuid}/protocol-mappers/models",
        headers=headers,
        json=payload,
        verify=CA_BUNDLE,
        timeout=10,
    ).raise_for_status()


def configure_keycloak():
    token = kc_admin_token(KC_URL, ENV)
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}

    # 1. Créer ou mettre à jour le realm senbank (politique mot de passe, brute-force, audit)
    realm_payload = {
        "realm": REALM,
        "enabled": True,
        "displayName": "SENBANK — Plateforme IAM",
        "sslRequired": "all" if KC_URL.startswith("https://") else "external",
        "passwordPolicy": "length(12) and upperCase(1) and digits(1) and specialChars(1) and notUsername",
        "bruteForceProtected": True,
        "failureFactor": 5,
        "waitIncrementSeconds": 300,
        "maxFailureWaitSeconds": 900,
        "eventsEnabled": True,
        "adminEventsEnabled": True,
        "adminEventsDetailsEnabled": True,
    }
    r = requests.get(f"{KC_URL}/admin/realms/{REALM}", headers=headers, verify=CA_BUNDLE, timeout=10)
    if r.status_code == 404:
        requests.post(
            f"{KC_URL}/admin/realms", headers=headers, json=realm_payload, verify=CA_BUNDLE, timeout=10
        ).raise_for_status()
        print(f"[OK] Realm '{REALM}' créé.")
    else:
        requests.put(
            f"{KC_URL}/admin/realms/{REALM}", headers=headers, json=realm_payload, verify=CA_BUNDLE, timeout=10
        ).raise_for_status()
        print(f"[OK] Realm '{REALM}' mis à jour.")

    # 2. Créer les rôles RBAC du realm
    roles = ["employe_agence", "responsable_agence", "admin_iam", "auditeur"]
    for role in roles:
        r = requests.get(f"{KC_URL}/admin/realms/{REALM}/roles/{role}", headers=headers, verify=CA_BUNDLE, timeout=10)
        if r.status_code == 404:
            requests.post(
                f"{KC_URL}/admin/realms/{REALM}/roles",
                headers=headers,
                json={"name": role},
                verify=CA_BUNDLE,
                timeout=10,
            ).raise_for_status()
    print(f"[OK] Rôles RBAC créés : {', '.join(roles)}")

    # 3. Configurer la fédération OpenLDAP (LDAPS par défaut + bind DN dédié si configuré)
    comps_resp = requests.get(
        f"{KC_URL}/admin/realms/{REALM}/components?type=org.keycloak.storage.UserStorageProvider",
        headers=headers,
        verify=CA_BUNDLE,
        timeout=10,
    )
    comps_resp.raise_for_status()
    ldap_id = next((c["id"] for c in comps_resp.json() if c["name"] == "openldap-senbank"), None)

    ldap_url = ENV.get("KC_LDAP_URL", "ldaps://openldap:636").strip()
    ldap_bind_dn = ENV.get("LDAP_BIND_DN", "").strip() or "cn=admin,dc=banque,dc=sn"
    ldap_bind_pw = get_secret(ENV, "LDAP_BIND_PASSWORD", "LDAP_BIND_PASSWORD_FILE", required=False) or get_secret(
        ENV, "LDAP_ADMIN_PASSWORD", "LDAP_ADMIN_PASSWORD_FILE", required=True
    )

    ldap_config = {
        "name": "openldap-senbank",
        "providerId": "ldap",
        "providerType": "org.keycloak.storage.UserStorageProvider",
        "config": {
            "enabled": ["true"],
            "editMode": ["READ_ONLY"],
            "syncRegistrations": ["false"],
            "vendor": ["other"],
            "usernameLDAPAttribute": ["uid"],
            "rdnLDAPAttribute": ["uid"],
            "uuidLDAPAttribute": ["entryUUID"],
            "userObjectClasses": ["inetOrgPerson"],
            "connectionUrl": [ldap_url],
            "useTruststoreSpi": ["always"],
            "usersDn": ["dc=banque,dc=sn"],
            "authType": ["simple"],
            "bindDn": [ldap_bind_dn],
            "bindCredential": [ldap_bind_pw],
            "searchScope": ["2"],
            "importEnabled": ["true"],
            "batchSizeForSync": ["1000"],
        },
    }
    if not ldap_id:
        r = requests.post(
            f"{KC_URL}/admin/realms/{REALM}/components",
            headers=headers,
            json=ldap_config,
            verify=CA_BUNDLE,
            timeout=10,
        )
        r.raise_for_status()
        ldap_id = r.headers["Location"].split("/")[-1]
        print(f"[OK] Fédération OpenLDAP configurée (id={ldap_id}, url={ldap_url}).")
    else:
        requests.put(
            f"{KC_URL}/admin/realms/{REALM}/components/{ldap_id}",
            headers=headers,
            json=ldap_config,
            verify=CA_BUNDLE,
            timeout=10,
        ).raise_for_status()
        print(f"[OK] Fédération OpenLDAP mise à jour (id={ldap_id}, url={ldap_url}).")

    # 4. Mapper les groupes LDAP
    mappers_resp = requests.get(
        f"{KC_URL}/admin/realms/{REALM}/components?parent={ldap_id}",
        headers=headers,
        verify=CA_BUNDLE,
        timeout=10,
    )
    mappers_resp.raise_for_status()
    if not any(m["name"] == "senbank-groups-mapper" for m in mappers_resp.json()):
        mapper_payload = {
            "name": "senbank-groups-mapper",
            "providerId": "group-ldap-mapper",
            "providerType": "org.keycloak.storage.ldap.mappers.LDAPStorageMapper",
            "parentId": ldap_id,
            "config": {
                "groups.dn": ["ou=Groupes,dc=banque,dc=sn"],
                "group.name.ldap.attribute": ["cn"],
                "group.object.classes": ["groupOfNames"],
                "membership.ldap.attribute": ["member"],
                "membership.attribute.type": ["DN"],
                "membership.user.ldap.attribute": ["uid"],
                "mode": ["READ_ONLY"],
                "user.roles.retrieve.strategy": ["LOAD_GROUPS_BY_MEMBER_ATTRIBUTE"],
            },
        }
        requests.post(
            f"{KC_URL}/admin/realms/{REALM}/components",
            headers=headers,
            json=mapper_payload,
            verify=CA_BUNDLE,
            timeout=10,
        ).raise_for_status()
        print("[OK] Mapper des groupes LDAP configuré.")

    # 5. Synchroniser les utilisateurs et groupes depuis OpenLDAP
    sync = requests.post(
        f"{KC_URL}/admin/realms/{REALM}/user-storage/{ldap_id}/sync?action=triggerFullSync",
        headers=headers,
        verify=CA_BUNDLE,
        timeout=15,
    )
    sync.raise_for_status()
    print(f"[OK] Synchronisation LDAP -> Keycloak : {sync.json().get('status', 'OK')}")

    # 6. Associer les groupes LDAP synchronisés aux rôles du realm
    group_to_role = {
        "employes_agence": "employe_agence",
        "responsables_agence": "responsable_agence",
        "admins_iam": "admin_iam",
        "auditeurs": "auditeur",
    }
    kc_groups_resp = requests.get(
        f"{KC_URL}/admin/realms/{REALM}/groups", headers=headers, verify=CA_BUNDLE, timeout=10
    )
    kc_groups_resp.raise_for_status()
    kc_groups = kc_groups_resp.json()
    for grp in kc_groups:
        role_name = group_to_role.get(grp["name"])
        if role_name:
            role_obj = requests.get(
                f"{KC_URL}/admin/realms/{REALM}/roles/{role_name}", headers=headers, verify=CA_BUNDLE, timeout=10
            ).json()
            requests.post(
                f"{KC_URL}/admin/realms/{REALM}/groups/{grp['id']}/role-mappings/realm",
                headers=headers,
                json=[role_obj],
                verify=CA_BUNDLE,
                timeout=10,
            ).raise_for_status()
    print("[OK] Mapping Groupes LDAP -> Rôles RBAC appliqué.")

    # 7. Créer / durcir les clients OIDC : ROPC désactivé, redirectUris exacts, PKCE S256 requis, aud explicite
    portail_origin = _strict_origin(PORTAIL_ORIGIN)
    validation_origin = _strict_origin(VALIDATION_ORIGIN)
    hub_origin = _strict_origin(HUB_ORIGIN)
    clients = [
        (
            "portail-agence",
            get_secret(ENV, "PORTAIL_CLIENT_SECRET", "PORTAIL_CLIENT_SECRET_FILE"),
            portail_origin,
        ),
        (
            "console-validation",
            get_secret(ENV, "VALIDATION_CLIENT_SECRET", "VALIDATION_CLIENT_SECRET_FILE"),
            validation_origin,
        ),
        (
            "iam-hub",
            get_secret(ENV, "HUB_CLIENT_SECRET", "HUB_CLIENT_SECRET_FILE"),
            hub_origin,
        ),
    ]
    existing_resp = requests.get(
        f"{KC_URL}/admin/realms/{REALM}/clients", headers=headers, verify=CA_BUNDLE, timeout=10
    )
    existing_resp.raise_for_status()
    existing_by_id = {c["clientId"]: c for c in existing_resp.json()}

    for cid, secret, origin in clients:
        client_payload = {
            "clientId": cid,
            "enabled": True,
            "protocol": "openid-connect",
            "publicClient": False,
            "secret": secret,
            "standardFlowEnabled": True,
            "directAccessGrantsEnabled": False,
            "implicitFlowEnabled": False,
            "redirectUris": [f"{origin}/callback"],
            "webOrigins": [origin],
            "attributes": {
                "pkce.code.challenge.method": "S256",
                "post.logout.redirect.uris": f"{origin}/",
            },
        }
        if cid not in existing_by_id:
            r = requests.post(
                f"{KC_URL}/admin/realms/{REALM}/clients",
                headers=headers,
                json=client_payload,
                verify=CA_BUNDLE,
                timeout=10,
            )
            r.raise_for_status()
            client_uuid = r.headers["Location"].split("/")[-1]
            print(f"[OK] Client SSO OIDC durci '{cid}' créé (ROPC=off, PKCE=S256, redirect exact).")
        else:
            client_uuid = existing_by_id[cid]["id"]
            requests.put(
                f"{KC_URL}/admin/realms/{REALM}/clients/{client_uuid}",
                headers=headers,
                json=client_payload,
                verify=CA_BUNDLE,
                timeout=10,
            ).raise_for_status()
            print(f"[OK] Client SSO OIDC '{cid}' durci et mis à jour.")
        _ensure_audience_mapper(headers, client_uuid, cid)

    # 8. Imposer dynamiquement CONFIGURE_TOTP (MFA) à TOUS les membres des groupes privilégiés (sans liste codée en dur)
    enforced_count = 0
    for grp in kc_groups:
        if grp["name"] not in PRIVILEGED_GROUPS:
            continue
        first = 0
        while True:
            members_resp = requests.get(
                f"{KC_URL}/admin/realms/{REALM}/groups/{grp['id']}/members",
                params={"first": first, "max": 100},
                headers=headers,
                verify=CA_BUNDLE,
                timeout=10,
            )
            members_resp.raise_for_status()
            members = members_resp.json()
            if not members:
                break
            for u in members:
                creds = requests.get(
                    f"{KC_URL}/admin/realms/{REALM}/users/{u['id']}/credentials",
                    headers=headers,
                    verify=CA_BUNDLE,
                    timeout=10,
                )
                creds.raise_for_status()
                has_otp = any(c.get("type") == "otp" for c in creds.json())
                if not has_otp:
                    req_actions = sorted(set(u.get("requiredActions", []) + ["CONFIGURE_TOTP"]))
                    requests.put(
                        f"{KC_URL}/admin/realms/{REALM}/users/{u['id']}",
                        headers=headers,
                        json={"requiredActions": req_actions},
                        verify=CA_BUNDLE,
                        timeout=10,
                    ).raise_for_status()
                    enforced_count += 1
            first += len(members)
    print(f"[OK] MFA TOTP imposé dynamiquement sur {enforced_count} compte(s) privilégié(s) non encore enrôlé(s).")
    write_audit_log("SETUP_KEYCLOAK", REALM, "SUCCESS", "Realm, LDAPS, SSO durci, RBAC, Brute-Force et MFA dynamique configurés")


def configure_vault():
    headers = {"X-Vault-Token": get_vault_token(ENV)}

    # 1. Activer le moteur KV v2 'pam/'
    mounts_resp = requests.get(f"{VAULT_URL}/v1/sys/mounts", headers=headers, verify=CA_BUNDLE, timeout=10)
    mounts_resp.raise_for_status()
    mounts = mounts_resp.json()
    if "pam/" not in mounts.get("data", mounts):
        requests.post(
            f"{VAULT_URL}/v1/sys/mounts/pam",
            headers=headers,
            json={"type": "kv", "options": {"version": "2"}},
            verify=CA_BUNDLE,
            timeout=10,
        ).raise_for_status()
        print("[OK] Moteur Vault PAM (kv-v2) activé sur pam/.")

    # 2. Enregistrer les secrets bancaires privilégiés depuis l'environnement / fichiers secrets (zéro secret en dur)
    core_db_password = get_secret(ENV, "CORE_BANKING_DB_PASSWORD", "CORE_BANKING_DB_PASSWORD_FILE")
    swift_api_key = get_secret(ENV, "SWIFT_API_KEY", "SWIFT_API_KEY_FILE")
    pam_secrets = {
        "core-banking-db": {"username": "svc_core_db", "password": core_db_password, "rotation_days": 30},
        "swift-gateway": {"api_key": swift_api_key, "owner": "adm.oury"},
    }
    for name, data in pam_secrets.items():
        requests.post(
            f"{VAULT_URL}/v1/pam/data/{name}",
            headers=headers,
            json={"data": data},
            verify=CA_BUNDLE,
            timeout=10,
        ).raise_for_status()
    print("[OK] Secrets privilégiés enregistrés dans Vault (pam/core-banking-db, pam/swift-gateway).")

    # 3. Créer les politiques moindre privilège (admin vs auditeur)
    policies = {
        "pam-admin-policy": 'path "pam/data/*" { capabilities = ["create", "read", "update", "list"] }',
        "pam-auditor-policy": 'path "pam/metadata/*" { capabilities = ["list", "read"] }',
    }
    for pname, rule in policies.items():
        requests.put(
            f"{VAULT_URL}/v1/sys/policies/acl/{pname}",
            headers=headers,
            json={"policy": rule},
            verify=CA_BUNDLE,
            timeout=10,
        ).raise_for_status()
    print("[OK] Politiques PAM Vault créées (pam-admin-policy, pam-auditor-policy).")

    # 4. Activer la journalisation d'audit Vault vers /var/log/iam/vault-audit.log
    audits_resp = requests.get(f"{VAULT_URL}/v1/sys/audit", headers=headers, verify=CA_BUNDLE, timeout=10)
    audits_resp.raise_for_status()
    audits = audits_resp.json()
    if "file/" not in audits.get("data", audits):
        r = requests.put(
            f"{VAULT_URL}/v1/sys/audit/file",
            headers=headers,
            json={"type": "file", "options": {"file_path": "/var/log/iam/vault-audit.log"}},
            verify=CA_BUNDLE,
            timeout=10,
        )
        r.raise_for_status()
        print("[OK] Journal d'audit Vault activé -> /var/log/iam/vault-audit.log")
    write_audit_log("SETUP_VAULT", "pam", "SUCCESS", "Coffre-fort PAM, secrets externalisés et politiques configurés")


if __name__ == "__main__":
    wait_for_service(f"{KC_URL}/realms/master", "Keycloak")
    wait_for_service(f"{VAULT_URL}/v1/sys/health", "HashiCorp Vault")
    configure_keycloak()
    configure_vault()
    print("\n=== Plateforme IAM SENBANK prête ! ===")
