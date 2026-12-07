#!/usr/bin/env python3
"""Tests reproductibles de sécurité et scénarios d'accès non autorisé (Point 10)
sans identifiants codés en dur et avec vérification probante de la protection anti-brute-force."""

import json
import sys
from urllib.parse import quote

import requests

from common import (
    REALM,
    REPORTS_DIR,
    get_ca_bundle,
    get_secret,
    kc_admin_token,
    load_env,
    validate_endpoint_url,
    write_audit_log,
)

ENV = load_env()
CA_BUNDLE = get_ca_bundle(ENV)
KC_URL = validate_endpoint_url(ENV.get("KC_URL", "https://localhost:8443"), "KC_URL", ENV)
VAULT_URL = validate_endpoint_url(ENV.get("VAULT_URL", "https://localhost:8200"), "VAULT_URL", ENV)
PORTAIL_URL = validate_endpoint_url(ENV.get("PORTAIL_ORIGIN", "https://localhost:8001"), "PORTAIL_ORIGIN", ENV)
VALIDATION_URL = validate_endpoint_url(
    ENV.get("VALIDATION_ORIGIN", "https://localhost:8002"), "VALIDATION_ORIGIN", ENV
)


def get_user_token(client_id: str, client_secret: str, username: str, password: str) -> requests.Response:
    return requests.post(
        f"{KC_URL}/realms/{REALM}/protocol/openid-connect/token",
        data={
            "grant_type": "password",
            "client_id": client_id,
            "client_secret": client_secret,
            "username": username,
            "password": password,
        },
        verify=CA_BUNDLE,
        timeout=10,
    )


def run_tests():
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    results = []

    def record(test_id, title, expected, actual, passed):
        status = "PASS" if passed else "FAIL"
        print(f"[{status}] {test_id} — {title} (attendu: {expected}, obtenu: {actual})")
        results.append({"id": test_id, "title": title, "expected": expected, "actual": actual, "status": status})

    portail_secret = get_secret(ENV, "PORTAIL_CLIENT_SECRET", "PORTAIL_CLIENT_SECRET_FILE")
    test_client_id = ENV.get("TEST_OIDC_CLIENT_ID", "portail-agence").strip()
    test_client_secret = get_secret(ENV, "TEST_OIDC_CLIENT_SECRET", required=False) or portail_secret

    emp_user = ENV.get("TEST_EMPLOYEE_USER", "awa.ndiaye").strip()
    emp_pass = get_secret(ENV, "TEST_EMPLOYEE_PASSWORD", required=False)
    dep_user = ENV.get("TEST_DEPROVISIONED_USER", "fatou.diop").strip()
    dep_pass = get_secret(ENV, "TEST_DEPROVISIONED_PASSWORD", required=False)

    # T1 : Accès anonyme au Portail Agence
    r = requests.get(f"{PORTAIL_URL}/api/protected", verify=CA_BUNDLE, timeout=10)
    record("T1", "Accès anonyme bloqué sur Portail Agence", 401, r.status_code, r.status_code == 401)

    # T2 : Contrôle ROPC désactivé sur client web portail-agence (SEC-18)
    if emp_pass:
        ropc_resp = get_user_token("portail-agence", portail_secret, emp_user, emp_pass)
        record(
            "T2_ROPC",
            "Flux ROPC (grant_type=password) refusé sur client web portail-agence",
            "400 (unauthorized_client)",
            ropc_resp.status_code,
            ropc_resp.status_code == 400,
        )
    else:
        print("[INFO] TEST_EMPLOYEE_PASSWORD non défini : test T2_ROPC ignoré.")

    # T3 : Compte déprovisionné vérifié désactivé côté Keycloak
    admin_tok = kc_admin_token(KC_URL, ENV)
    admin_headers = {"Authorization": f"Bearer {admin_tok}"}
    dep_resp = requests.get(
        f"{KC_URL}/admin/realms/{REALM}/users",
        params={"username": dep_user, "exact": "true"},
        headers=admin_headers,
        verify=CA_BUNDLE,
        timeout=10,
    )
    dep_resp.raise_for_status()
    dep_users = dep_resp.json()
    dep_disabled = bool(dep_users and dep_users[0].get("enabled") is False)
    record("T3", f"Compte déprovisionné ({dep_user}) désactivé dans Keycloak", True, dep_disabled, dep_disabled)
    if dep_pass:
        tok_dep = get_user_token(test_client_id, test_client_secret, dep_user, dep_pass)
        record("T3b", f"Authentification rejetée pour {dep_user}", "400/401", tok_dep.status_code, tok_dep.status_code in (400, 401))

    # T4 : Vérification probante de la protection anti-brute-force (configuration realm + statut verrouillage)
    realm_cfg = requests.get(
        f"{KC_URL}/admin/realms/{REALM}", headers=admin_headers, verify=CA_BUNDLE, timeout=10
    )
    realm_cfg.raise_for_status()
    bf_enabled = bool(realm_cfg.json().get("bruteForceProtected") is True and realm_cfg.json().get("failureFactor", 99) <= 5)
    record("T4a", "Protection anti-brute-force active dans le realm (failureFactor <= 5)", True, bf_enabled, bf_enabled)

    emp_lookup = requests.get(
        f"{KC_URL}/admin/realms/{REALM}/users",
        params={"username": emp_user, "exact": "true"},
        headers=admin_headers,
        verify=CA_BUNDLE,
        timeout=10,
    )
    emp_lookup.raise_for_status()
    if emp_lookup.json():
        emp_kc_id = quote(str(emp_lookup.json()[0]["id"]), safe="")
        bf_status = requests.get(
            f"{KC_URL}/admin/realms/{REALM}/attack-detection/brute-force/users/{emp_kc_id}",
            headers=admin_headers,
            verify=CA_BUNDLE,
            timeout=10,
        )
        bf_status.raise_for_status()
        record("T4b", "API attack-detection brute-force opérationnelle", 200, bf_status.status_code, bf_status.status_code == 200)

    # T5 : Accès Vault PAM avec jeton invalide bloqué
    r_vault = requests.get(
        f"{VAULT_URL}/v1/pam/data/core-banking-db",
        headers={"X-Vault-Token": "invalid-test-token"},
        verify=CA_BUNDLE,
        timeout=10,
    )
    record("T5", "Accès non autorisé au coffre-fort Vault bloqué", 403, r_vault.status_code, r_vault.status_code == 403)

    # T6 : Accès anonyme Console Validation bloqué
    r_val = requests.get(f"{VALIDATION_URL}/api/protected", verify=CA_BUNDLE, timeout=10)
    record("T6", "Accès anonyme bloqué sur Console Validation", 401, r_val.status_code, r_val.status_code == 401)

    out_path = REPORTS_DIR / "security_tests.json"
    out_path.write_text(json.dumps(results, indent=2, ensure_ascii=False), encoding="utf-8")
    passed = sum(1 for x in results if x["status"] == "PASS")
    write_audit_log("SECURITY_TESTS", REALM, "COMPLETED", f"{passed}/{len(results)} tests réussis")
    print(f"\nRapport enregistré dans {out_path} ({passed}/{len(results)} PASS)")
    if passed != len(results):
        sys.exit(1)


if __name__ == "__main__":
    run_tests()
