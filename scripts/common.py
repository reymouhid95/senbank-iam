import base64
import hashlib
import json
import os
import ssl
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

import requests
from ldap3 import ALL, Connection, Server, Tls

BASE_DIR = Path(__file__).resolve().parent.parent
LOG_FILE = BASE_DIR / "logs" / "iam-events.log"
REPORTS_DIR = BASE_DIR / "reports"
BASE_DN = "dc=banque,dc=sn"
REALM = "senbank"


def load_env() -> dict[str, str]:
    """Charge .env (optionnel) puis applique la priorité stricte aux variables d'environnement."""
    env: dict[str, str] = {}
    env_path = BASE_DIR / ".env"
    if env_path.exists():
        for line in env_path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                env[k.strip()] = v.strip()
    env.update(os.environ)
    return env


def is_dev_mode(env: dict[str, str]) -> bool:
    """Mode développement strictement opt-in (fail-closed)."""
    return env.get("APP_ENV", "").strip() == "development"


def get_secret(
    env: dict[str, str],
    key: str,
    file_key: str | None = None,
    required: bool = True,
) -> str:
    """Lit un secret depuis un fichier (*_FILE) ou une variable d'environnement."""
    fkey = file_key or f"{key}_FILE"
    fpath = env.get(fkey, "").strip()
    if fpath:
        p = Path(fpath)
        if not p.is_file():
            raise RuntimeError(f"Fichier secret introuvable ({fkey}): {fpath}")
        val = p.read_text(encoding="utf-8").strip()
        if val:
            return val
    val = env.get(key, "").strip()
    if required and not val:
        raise RuntimeError(f"Secret obligatoire absent : définir {fkey} ou {key}")
    return val


def get_ca_bundle(env: dict[str, str]) -> str | bool:
    """Retourne le chemin du CA bundle (ou True pour la validation TLS système, jamais False)."""
    ca_path = env.get("REQUESTS_CA_BUNDLE", "").strip()
    return ca_path if ca_path else True


def validate_endpoint_url(url: str, name: str, env: dict[str, str]) -> str:
    """Valide un endpoint HTTP(S) via urlparse : HTTPS obligatoire hors APP_ENV=development."""
    parsed = urlparse(url)
    if parsed.scheme not in ("https", "http") or not parsed.hostname:
        raise ValueError(f"URL invalide pour {name}: {url}")
    if parsed.scheme != "https":
        if not (is_dev_mode(env) and parsed.hostname in {"localhost", "127.0.0.1", "::1"}):
            raise ValueError(f"TLS (https://) obligatoire pour {name}: {url}")
    return url.rstrip("/")


def hash_ssha(password: str) -> str:
    """Génère un condensat OpenLDAP {SSHA} salé aléatoirement (16 octets)."""
    salt = os.urandom(16)
    digest = hashlib.sha1(password.encode("utf-8") + salt).digest()
    return "{SSHA}" + base64.b64encode(digest + salt).decode("ascii")


def create_ldap_connection(env: dict[str, str]) -> Connection:
    """Établit une connexion LDAP sécurisée (LDAPS/TLS vérifié) avec compte de service dédié."""
    host = env.get("LDAP_HOST", "localhost").strip()
    use_tls = env.get("LDAP_USE_TLS", "true").strip().lower() == "true"
    if not use_tls and not is_dev_mode(env):
        raise RuntimeError("LDAPS/TLS obligatoire hors APP_ENV=development (LDAP_USE_TLS=true)")

    port = int(env.get("LDAP_PORT", "636" if use_tls else "389"))
    ca_file = env.get("REQUESTS_CA_BUNDLE", "").strip() or None
    tls_cfg = Tls(validate=ssl.CERT_REQUIRED, ca_certs_file=ca_file) if use_tls else None

    bind_dn = env.get("LDAP_BIND_DN", "").strip() or f"cn=admin,{BASE_DN}"
    bind_pw = get_secret(env, "LDAP_BIND_PASSWORD", "LDAP_BIND_PASSWORD_FILE", required=False) or get_secret(
        env, "LDAP_ADMIN_PASSWORD", "LDAP_ADMIN_PASSWORD_FILE", required=True
    )

    server = Server(host, port=port, use_ssl=use_tls, tls=tls_cfg, get_info=ALL)
    return Connection(server, user=bind_dn, password=bind_pw, auto_bind=True)


def write_audit_log(action: str, target: str, status: str, details: str):
    LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
    entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "service": "iam-automation",
        "action": action,
        "target": target,
        "status": status,
        "details": details,
    }
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")


def kc_admin_token(kc_url: str, env: dict[str, str], allow_bootstrap_fallback: bool = True) -> str:
    """Obtient un jeton Keycloak via compte de service OIDC (client_credentials) prioritairement."""
    ca_bundle = get_ca_bundle(env)
    svc_client_id = env.get("KC_SVC_CLIENT_ID", "").strip()
    if svc_client_id:
        svc_secret = get_secret(env, "KC_SVC_CLIENT_SECRET", "KC_SVC_CLIENT_SECRET_FILE")
        r = requests.post(
            f"{kc_url}/realms/{REALM}/protocol/openid-connect/token",
            data={
                "grant_type": "client_credentials",
                "client_id": svc_client_id,
                "client_secret": svc_secret,
            },
            verify=ca_bundle,
            timeout=15,
        )
        r.raise_for_status()
        return r.json()["access_token"]

    if not allow_bootstrap_fallback:
        raise RuntimeError("Compte de service Keycloak requis (KC_SVC_CLIENT_ID / KC_SVC_CLIENT_SECRET)")

    admin_user = env.get("KC_ADMIN_USER", "").strip()
    if not admin_user:
        raise RuntimeError("KC_ADMIN_USER absent pour le bootstrap Keycloak")
    admin_pw = get_secret(env, "KC_ADMIN_PASSWORD", "KC_ADMIN_PASSWORD_FILE")
    r = requests.post(
        f"{kc_url}/realms/master/protocol/openid-connect/token",
        data={
            "grant_type": "password",
            "client_id": "admin-cli",
            "username": admin_user,
            "password": admin_pw,
        },
        verify=ca_bundle,
        timeout=15,
    )
    r.raise_for_status()
    return r.json()["access_token"]


def get_vault_token(env: dict[str, str]) -> str:
    """Privilégie un jeton Vault scopé (VAULT_TOKEN / VAULT_TOKEN_FILE) plutôt que le root token."""
    token = get_secret(env, "VAULT_TOKEN", "VAULT_TOKEN_FILE", required=False)
    if token:
        return token
    return get_secret(env, "VAULT_ROOT_TOKEN", "VAULT_ROOT_TOKEN_FILE", required=True)
