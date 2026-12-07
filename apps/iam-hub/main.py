import base64
import csv
import hashlib
import hmac
import json
import os
import re
import secrets
import ssl
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional
from urllib.parse import quote, urlencode, urlparse

import jwt
import requests
import uvicorn
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from ldap3 import ALL, MODIFY_ADD, MODIFY_DELETE, MODIFY_REPLACE, Connection, Server, Tls
from ldap3.utils.conv import escape_filter_chars
from ldap3.utils.dn import escape_rdn
from pydantic import BaseModel


def _read_secret(env_key: str, file_env_key: str, required: bool = True) -> str:
    """Lit un secret depuis un fichier Docker (*_FILE) ou une variable d'environnement (fail-closed)."""
    fpath = os.getenv(file_env_key, "").strip()
    if fpath:
        p = Path(fpath)
        if p.is_file():
            val = p.read_text(encoding="utf-8").strip()
            if val:
                return val
        elif required:
            raise RuntimeError(f"Fichier secret introuvable pour {file_env_key}: {fpath}")
    val = os.getenv(env_key, "").strip()
    if required and not val:
        raise RuntimeError(f"Secret obligatoire absent : définir {file_env_key} ou {env_key}")
    return val


def _validate_url(url: str, name: str, allow_http_dev: bool, internal_ok: bool = False) -> str:
    parsed = urlparse(url)
    if parsed.scheme not in ("https", "http") or not parsed.hostname:
        raise RuntimeError(f"URL invalide pour {name}: {url}")
    if parsed.scheme != "https" and not (allow_http_dev or internal_ok):
        raise RuntimeError(f"HTTPS obligatoire hors développement pour {name}: {url}")
    return url.rstrip("/")


IS_DEV = os.getenv("APP_ENV", "").strip() == "development"
COOKIE_SECURE = not IS_DEV

APP_PORT = int(os.getenv("APP_PORT", "8000"))
REQUIRE_MFA_FOR_ADMIN = os.getenv("REQUIRE_MFA", "true").strip().lower() == "true"

LDAP_HOST = os.getenv("LDAP_HOST", "openldap").strip()
LDAP_USE_TLS = os.getenv("LDAP_USE_TLS", "true").strip().lower() == "true"
if not LDAP_USE_TLS and not IS_DEV:
    raise RuntimeError("LDAPS obligatoire hors APP_ENV=development (LDAP_USE_TLS=true)")
LDAP_PORT = int(os.getenv("LDAP_PORT", "636" if LDAP_USE_TLS else "389"))
BASE_DN = os.getenv("LDAP_BASE_DN", "dc=banque,dc=sn").strip()
LDAP_BIND_DN = os.getenv("LDAP_BIND_DN", f"cn=admin,{BASE_DN}").strip()

KC_INTERNAL_URL = _validate_url(os.getenv("KC_INTERNAL_URL", "https://keycloak:8443"), "KC_INTERNAL_URL", IS_DEV)
KC_PUBLIC_URL = _validate_url(os.getenv("KC_PUBLIC_URL", "https://localhost:8443"), "KC_PUBLIC_URL", IS_DEV)
KC_REALM = os.getenv("KC_REALM", "senbank").strip()
KC_ADMIN_USER = os.getenv("KC_ADMIN_USER", "kc_bootstrap_svc").strip()

CLIENT_ID = os.getenv("CLIENT_ID", "iam-hub").strip()
CLIENT_SECRET = _read_secret("CLIENT_SECRET", "CLIENT_SECRET_FILE", required=True)
SESSION_SIGNING_KEY = _read_secret("SESSION_SIGNING_KEY", "SESSION_SIGNING_KEY_FILE", required=True)
REDIRECT_URI = _validate_url(
    os.getenv("REDIRECT_URI", f"https://localhost:{APP_PORT}/callback"),
    "REDIRECT_URI",
    IS_DEV,
)
_redir = urlparse(REDIRECT_URI)
HUB_PUBLIC_ORIGIN = f"{_redir.scheme}://{_redir.netloc}"

VAULT_URL = _validate_url(os.getenv("VAULT_URL", "https://vault:8200"), "VAULT_URL", IS_DEV)
PORTAIL_URL = _validate_url(os.getenv("PORTAIL_INTERNAL_URL", "http://portail-agence:8001"), "PORTAIL_INTERNAL_URL", IS_DEV, internal_ok=True)
VALIDATION_URL = _validate_url(
    os.getenv("VALIDATION_INTERNAL_URL", "http://console-validation:8002"),
    "VALIDATION_INTERNAL_URL",
    IS_DEV,
    internal_ok=True,
)

CA_BUNDLE_PATH = os.getenv("REQUESTS_CA_BUNDLE", "").strip() or None
REQ_VERIFY: str | bool = CA_BUNDLE_PATH if CA_BUNDLE_PATH else True

LOG_READ_DIR = Path(os.getenv("LOG_READ_DIR", "/var/log/iam"))
LOG_WRITE_DIR = Path(os.getenv("LOG_WRITE_DIR", "/var/log/iam-hub"))
DATA_DIR = Path(os.getenv("DATA_DIR", "/app/data"))

EXPECTED_ISSUER = f"{KC_PUBLIC_URL}/realms/{KC_REALM}"
JWKS_URL = f"{KC_INTERNAL_URL}/realms/{KC_REALM}/protocol/openid-connect/certs"
TOKEN_URL = f"{KC_INTERNAL_URL}/realms/{KC_REALM}/protocol/openid-connect/token"
USERINFO_URL = f"{KC_INTERNAL_URL}/realms/{KC_REALM}/protocol/openid-connect/userinfo"

SSL_CTX = ssl.create_default_context(cafile=CA_BUNDLE_PATH)
JWK_CLIENT = jwt.PyJWKClient(JWKS_URL, cache_keys=True, lifespan=300, ssl_context=SSL_CTX)

UID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,62}$")
SECRET_NAME_RE = re.compile(r"^[a-zA-Z0-9_-]{1,64}$")
ALLOWED_AGENCES = {"Dakar-Plateau", "Almadies", "Thies", "Admins"}
ALLOWED_GROUPS = {"employes_agence", "responsables_agence", "admins_iam", "auditeurs"}
PRIVILEGED_GROUPS = {"responsables_agence", "admins_iam", "auditeurs"}
SOD_FORBIDDEN_PAIRS = [
    ("admins_iam", "employes_agence"),
    ("admins_iam", "responsables_agence"),
    ("admins_iam", "auditeurs"),
    ("employes_agence", "responsables_agence"),
]

app = FastAPI(
    title="SENBANK IAM Hub — Plateforme Centralisée",
    docs_url="/docs" if IS_DEV else None,
    redoc_url=None,
)
app.mount("/static", StaticFiles(directory="/app/static"), name="static")


@app.middleware("http")
async def security_headers_middleware(request: Request, call_next):
    response = await call_next(request)
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline' https://cdn.tailwindcss.com; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com; "
        "img-src 'self' data:; "
        "connect-src 'self'; "
        "frame-ancestors 'none'"
    )
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store"
    if not IS_DEV:
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response


def _hash_ssha(password: str) -> str:
    salt = os.urandom(16)
    digest = hashlib.sha1(password.encode("utf-8") + salt).digest()
    return "{SSHA}" + base64.b64encode(digest + salt).decode("ascii")


def _sign_oidc_tx(payload: dict) -> str:
    raw = base64.urlsafe_b64encode(json.dumps(payload, separators=(",", ":")).encode("utf-8")).decode("ascii")
    sig = hmac.new(SESSION_SIGNING_KEY.encode("utf-8"), raw.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{raw}.{sig}"


def _verify_oidc_tx(cookie_val: str) -> dict:
    if not cookie_val or "." not in cookie_val:
        raise HTTPException(status_code=400, detail="Transaction OIDC invalide ou expirée")
    raw, sig = cookie_val.rsplit(".", 1)
    expected = hmac.new(SESSION_SIGNING_KEY.encode("utf-8"), raw.encode("ascii"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected):
        raise HTTPException(status_code=400, detail="Signature de transaction OIDC invalide")
    try:
        data = json.loads(base64.urlsafe_b64decode(raw.encode("ascii")).decode("utf-8"))
    except Exception:
        raise HTTPException(status_code=400, detail="Payload OIDC invalide")
    if time.time() > float(data.get("exp", 0)):
        raise HTTPException(status_code=400, detail="Transaction OIDC expirée")
    return data


def _pkce_challenge(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def write_log(action: str, target: str, status: str, details: str, actor: str = "system"):
    LOG_WRITE_DIR.mkdir(parents=True, exist_ok=True)
    entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "service": "iam-hub",
        "actor": actor,
        "action": action,
        "target": target,
        "status": status,
        "details": details,
    }
    with open(LOG_WRITE_DIR / "iam-hub.log", "a", encoding="utf-8") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")


def _extract_token(request: Request) -> str | None:
    auth = request.headers.get("Authorization", "")
    if auth.startswith("Bearer "):
        return auth.split(" ", 1)[1].strip()
    return request.cookies.get("hub_access_token")


def _user_has_active_otp(kc_user_id: str) -> bool:
    """Vérifie côté Keycloak Admin que l'utilisateur possède bien un facteur OTP actif."""
    try:
        h = kc_headers()
        r = requests.get(
            f"{KC_INTERNAL_URL}/admin/realms/{KC_REALM}/users/{quote(kc_user_id, safe='')}/credentials",
            headers=h,
            verify=REQ_VERIFY,
            timeout=5,
        )
        return r.status_code == 200 and any(c.get("type") == "otp" for c in r.json())
    except Exception:
        return False


def _authenticate_user(request: Request) -> dict:
    token = _extract_token(request)
    if not token:
        raise HTTPException(status_code=401, detail="Authentification SSO Keycloak requise")

    try:
        signing_key = JWK_CLIENT.get_signing_key_from_jwt(token)
        claims = jwt.decode(
            token,
            signing_key.key,
            algorithms=["RS256"],
            audience=CLIENT_ID,
            issuer=EXPECTED_ISSUER,
            options={"require": ["exp", "iss", "sub", "aud"]},
        )
    except jwt.PyJWTError:
        raise HTTPException(status_code=401, detail="Jeton SSO invalide ou expiré")

    if claims.get("azp") != CLIENT_ID:
        raise HTTPException(status_code=401, detail="Jeton émis pour un autre client")

    try:
        ui = requests.get(
            USERINFO_URL,
            headers={"Authorization": f"Bearer {token}"},
            verify=REQ_VERIFY,
            timeout=5,
        )
    except requests.RequestException:
        raise HTTPException(status_code=503, detail="Vérification Keycloak indisponible")
    if ui.status_code != 200:
        raise HTTPException(status_code=401, detail="Session expirée ou révoquée")

    roles = claims.get("realm_access", {}).get("roles", [])
    if not isinstance(roles, list):
        roles = []

    amr = claims.get("amr", []) or []
    acr = str(claims.get("acr", ""))
    sub = str(claims.get("sub", ""))
    mfa_verified = (
        "otp" in amr
        or "mfa" in amr
        or acr in {"2", "mfa", "urn:keycloak:acr:mfa"}
        or (bool(sub) and _user_has_active_otp(sub))
    )

    return {
        "username": str(claims.get("preferred_username", "unknown")),
        "email": str(claims.get("email", "")),
        "roles": roles,
        "is_admin": "admin_iam" in roles,
        "is_auditor": "auditeur" in roles,
        "mfa_verified": mfa_verified,
    }


def require_reader(request: Request) -> dict:
    """Autorise la lecture du Hub uniquement aux rôles admin_iam et auditeur."""
    user = _authenticate_user(request)
    if not (user["is_admin"] or user["is_auditor"]):
        raise HTTPException(status_code=403, detail="Accès réservé aux administrateurs IAM et auditeurs")
    return user


def require_admin(request: Request) -> dict:
    """Autorise les opérations d'administration et l'accès PAM uniquement à admin_iam (+ MFA + CSRF)."""
    user = _authenticate_user(request)
    if not user["is_admin"]:
        raise HTTPException(status_code=403, detail="Action réservée au rôle admin_iam")
    if REQUIRE_MFA_FOR_ADMIN and not user["mfa_verified"]:
        raise HTTPException(status_code=403, detail="Authentification MFA TOTP obligatoire pour les actions admin_iam")
    if request.method in ("POST", "PUT", "PATCH", "DELETE"):
        if request.headers.get("X-Requested-With") != "XMLHttpRequest":
            raise HTTPException(status_code=403, detail="En-tête anti-CSRF manquant")
        origin = request.headers.get("Origin", "").strip()
        if origin and urlparse(origin).netloc != urlparse(HUB_PUBLIC_ORIGIN).netloc:
            raise HTTPException(status_code=403, detail="Origine de requête non autorisée")
    return user


def ldap_conn() -> Connection:
    pw = _read_secret("LDAP_BIND_PASSWORD", "LDAP_BIND_PASSWORD_FILE", required=False) or _read_secret(
        "LDAP_ADMIN_PASSWORD", "LDAP_ADMIN_PASSWORD_FILE", required=True
    )
    tls_cfg = Tls(validate=ssl.CERT_REQUIRED, ca_certs_file=CA_BUNDLE_PATH) if LDAP_USE_TLS else None
    server = Server(LDAP_HOST, port=LDAP_PORT, use_ssl=LDAP_USE_TLS, tls=tls_cfg, get_info=ALL)
    return Connection(server, user=LDAP_BIND_DN, password=pw, auto_bind=True)


def kc_headers() -> dict:
    svc_id = os.getenv("KC_SVC_CLIENT_ID", "").strip()
    if svc_id:
        svc_sec = _read_secret("KC_SVC_CLIENT_SECRET", "KC_SVC_CLIENT_SECRET_FILE", required=True)
        r = requests.post(
            f"{KC_INTERNAL_URL}/realms/{KC_REALM}/protocol/openid-connect/token",
            data={"grant_type": "client_credentials", "client_id": svc_id, "client_secret": svc_sec},
            verify=REQ_VERIFY,
            timeout=10,
        )
    else:
        kc_pw = _read_secret("KC_ADMIN_PASSWORD", "KC_ADMIN_PASSWORD_FILE", required=True)
        r = requests.post(
            f"{KC_INTERNAL_URL}/realms/master/protocol/openid-connect/token",
            data={"grant_type": "password", "client_id": "admin-cli", "username": KC_ADMIN_USER, "password": kc_pw},
            verify=REQ_VERIFY,
            timeout=10,
        )
    r.raise_for_status()
    return {"Authorization": f"Bearer {r.json()['access_token']}", "Content-Type": "application/json"}


def vault_headers() -> dict:
    tok = _read_secret("VAULT_TOKEN", "VAULT_TOKEN_FILE", required=True)
    return {"X-Vault-Token": tok}


def trigger_kc_sync(headers: dict):
    comps = requests.get(
        f"{KC_INTERNAL_URL}/admin/realms/{KC_REALM}/components?type=org.keycloak.storage.UserStorageProvider",
        headers=headers,
        verify=REQ_VERIFY,
        timeout=10,
    )
    comps.raise_for_status()
    for c in comps.json():
        if c["name"] == "openldap-senbank":
            requests.post(
                f"{KC_INTERNAL_URL}/admin/realms/{KC_REALM}/user-storage/{c['id']}/sync?action=triggerFullSync",
                headers=headers,
                verify=REQ_VERIFY,
                timeout=15,
            ).raise_for_status()


def fetch_all_kc_users(headers: dict) -> list[dict]:
    all_users: list[dict] = []
    first = 0
    while True:
        r = requests.get(
            f"{KC_INTERNAL_URL}/admin/realms/{KC_REALM}/users",
            params={"first": first, "max": 100},
            headers=headers,
            verify=REQ_VERIFY,
            timeout=10,
        )
        r.raise_for_status()
        batch = r.json()
        if not batch:
            break
        all_users.extend(batch)
        first += len(batch)
    return all_users


def get_directory_snapshot() -> tuple[list[dict], list[dict]]:
    conn = ldap_conn()
    try:
        conn.search(BASE_DN, "(objectClass=inetOrgPerson)", attributes=["uid", "cn", "mail", "title", "employeeNumber"])
        users: dict[str, dict] = {}
        for e in conn.entries:
            dn = e.entry_dn
            ou = "Admins" if "ou=Admins" in dn else (dn.split("ou=")[1].split(",")[0] if "ou=" in dn else "Autre")
            users[str(e.uid)] = {
                "uid": str(e.uid),
                "dn": dn,
                "cn": str(e.cn),
                "mail": str(e.mail) if e.mail else "",
                "title": str(e.title) if e.title else "",
                "matricule": str(e.employeeNumber) if e.employeeNumber else "",
                "agence": ou,
                "groups": [],
                "kc_enabled": True,
                "mfa_enrolled": False,
            }

        conn.search(f"ou=Groupes,{BASE_DN}", "(objectClass=groupOfNames)", attributes=["cn", "member"])
        for g in conn.entries:
            gname = str(g.cn)
            for m in g.member:
                for u in users.values():
                    if u["dn"].lower() == str(m).lower():
                        u["groups"].append(gname)
    finally:
        conn.unbind()

    local_kc_only: list[dict] = []
    try:
        h = kc_headers()
        for ku in fetch_all_kc_users(h):
            uname = ku.get("username", "")
            if uname.startswith("service-account-"):
                continue
            if uname in users:
                users[uname]["kc_enabled"] = ku.get("enabled", True)
                users[uname]["kc_id"] = ku.get("id")
                creds = requests.get(
                    f"{KC_INTERNAL_URL}/admin/realms/{KC_REALM}/users/{ku['id']}/credentials",
                    headers=h,
                    verify=REQ_VERIFY,
                    timeout=10,
                )
                creds.raise_for_status()
                users[uname]["mfa_enrolled"] = any(c.get("type") == "otp" for c in creds.json())
            elif ku.get("enabled", True):
                local_kc_only.append(ku)
    except Exception:
        pass

    return list(users.values()), local_kc_only


def run_audit_logic(users: list[dict], local_kc_only: list[dict]) -> list[dict]:
    rh_users: dict[str, dict] = {}
    ref_file = DATA_DIR / "rh_reference.csv"
    if ref_file.exists():
        with open(ref_file, encoding="utf-8") as f:
            for row in csv.DictReader(f):
                rh_users[row["uid"].strip()] = row

    findings: list[dict] = []
    for ku in local_kc_only:
        findings.append({
            "uid": ku.get("username", "unknown"),
            "severite": "HAUTE",
            "type": "COMPTE_LOCAL_NON_FEDERE",
            "detail": "Compte actif présent dans Keycloak mais absent d'OpenLDAP.",
        })

    for u in users:
        uid = u["uid"]
        groups = sorted(set(u["groups"]))
        rh_entry = rh_users.get(uid)
        rh_active = bool(rh_entry and rh_entry.get("statut", "").strip().upper() == "ACTIF")

        if u["kc_enabled"] and not rh_active:
            reason = "absent du référentiel RH" if not rh_entry else f"statut RH={rh_entry.get('statut')}"
            findings.append({
                "uid": uid,
                "severite": "CRITIQUE",
                "type": "COMPTE_ORPHELIN",
                "detail": f"Compte actif non autorisé ({reason}, groupes: {groups})",
            })
        for role_a, role_b in SOD_FORBIDDEN_PAIRS:
            if role_a in groups and role_b in groups:
                findings.append({
                    "uid": uid,
                    "severite": "CRITIQUE",
                    "type": "CONFLIT_SOD",
                    "detail": f"Cumul interdit ({role_a} + {role_b}) : {groups}",
                })
        if u["kc_enabled"] and any(g in PRIVILEGED_GROUPS for g in groups) and not u["mfa_enrolled"]:
            findings.append({
                "uid": uid,
                "severite": "HAUTE",
                "type": "MFA_NON_ENROLE",
                "detail": f"Compte privilégié ({groups}) sans facteur TOTP configuré.",
            })
    return findings


@app.get("/")
def index():
    return FileResponse("/app/static/index.html")


@app.get("/login")
def login(request: Request):
    # Normalise l'hôte (ex. 127.0.0.1 -> localhost) pour garantir que le cookie oidc_tx corresponde à REDIRECT_URI
    req_host = request.headers.get("host", "")
    expected_host = urlparse(HUB_PUBLIC_ORIGIN).netloc
    if req_host and expected_host and req_host != expected_host:
        return RedirectResponse(f"{HUB_PUBLIC_ORIGIN}/login", status_code=302)

    state = secrets.token_urlsafe(32)
    nonce = secrets.token_urlsafe(32)
    code_verifier = secrets.token_urlsafe(64)
    tx_cookie = _sign_oidc_tx({
        "state": state,
        "nonce": nonce,
        "code_verifier": code_verifier,
        "exp": time.time() + 900,
    })
    params = urlencode({
        "client_id": CLIENT_ID,
        "response_type": "code",
        "scope": "openid profile email",
        "redirect_uri": REDIRECT_URI,
        "state": state,
        "nonce": nonce,
        "code_challenge": _pkce_challenge(code_verifier),
        "code_challenge_method": "S256",
    })
    resp = RedirectResponse(f"{KC_PUBLIC_URL}/realms/{KC_REALM}/protocol/openid-connect/auth?{params}")
    resp.set_cookie(
        "hub_oidc_tx",
        tx_cookie,
        httponly=True,
        secure=COOKIE_SECURE,
        samesite="lax",
        max_age=900,
        path="/callback",
    )
    return resp


@app.get("/callback")
def callback(request: Request, code: str, state: str):
    tx_data = _verify_oidc_tx(request.cookies.get("hub_oidc_tx", ""))
    if not hmac.compare_digest(state, str(tx_data.get("state", ""))):
        raise HTTPException(status_code=400, detail="Paramètre state OIDC invalide")

    r = requests.post(
        TOKEN_URL,
        data={
            "grant_type": "authorization_code",
            "client_id": CLIENT_ID,
            "client_secret": CLIENT_SECRET,
            "code": code,
            "redirect_uri": REDIRECT_URI,
            "code_verifier": tx_data["code_verifier"],
        },
        verify=REQ_VERIFY,
        timeout=10,
    )
    if r.status_code != 200:
        raise HTTPException(status_code=400, detail="Échec de l'authentification OIDC")

    tokens = r.json()
    id_token = tokens.get("id_token")
    access_token = tokens.get("access_token")
    if not id_token or not access_token:
        raise HTTPException(status_code=400, detail="Réponse OIDC incomplète")

    try:
        key = JWK_CLIENT.get_signing_key_from_jwt(id_token)
        id_claims = jwt.decode(
            id_token,
            key.key,
            algorithms=["RS256"],
            audience=CLIENT_ID,
            issuer=EXPECTED_ISSUER,
            options={"require": ["exp", "iss", "sub", "aud", "nonce"]},
        )
    except jwt.PyJWTError:
        raise HTTPException(status_code=400, detail="Jeton d'identité OIDC invalide")

    if not hmac.compare_digest(str(id_claims.get("nonce", "")), str(tx_data.get("nonce", ""))):
        raise HTTPException(status_code=400, detail="Nonce OIDC invalide")

    resp = RedirectResponse(url="/", status_code=302)
    resp.delete_cookie("hub_oidc_tx", path="/callback")
    resp.set_cookie("hub_access_token", access_token, httponly=True, secure=COOKIE_SECURE, samesite="lax")
    resp.set_cookie("hub_id_token", id_token, httponly=True, secure=COOKIE_SECURE, samesite="lax", path="/logout")
    return resp


@app.get("/logout")
def logout(request: Request):
    params = {"client_id": CLIENT_ID, "post_logout_redirect_uri": f"{HUB_PUBLIC_ORIGIN}/"}
    id_tok = request.cookies.get("hub_id_token")
    if id_tok:
        params["id_token_hint"] = id_tok
    resp = RedirectResponse(
        url=f"{KC_PUBLIC_URL}/realms/{KC_REALM}/protocol/openid-connect/logout?{urlencode(params)}",
        status_code=302,
    )
    resp.delete_cookie("hub_access_token")
    resp.delete_cookie("hub_id_token", path="/logout")
    resp.delete_cookie("hub_oidc_tx", path="/callback")
    return resp


@app.get("/api/me")
def api_me(user: dict = Depends(require_reader)):
    return {"authenticated": True, **user}


@app.get("/api/overview")
def api_overview(user: dict = Depends(require_reader)):
    users, local_kc_only = get_directory_snapshot()
    health = {}
    for name, url in [
        ("Keycloak", f"{KC_INTERNAL_URL}/realms/{KC_REALM}"),
        ("Vault", f"{VAULT_URL}/v1/sys/health"),
        ("Portail Agence", f"{PORTAIL_URL}/"),
        ("Console Validation", f"{VALIDATION_URL}/"),
    ]:
        try:
            r = requests.get(url, verify=REQ_VERIFY, timeout=2)
            health[name] = "UP" if r.status_code < 500 else "DEGRADED"
        except Exception:
            health[name] = "DOWN"
    health["OpenLDAP"] = "UP" if users else "DOWN"

    vault_secrets = 0
    try:
        r = requests.request("LIST", f"{VAULT_URL}/v1/pam/metadata", headers=vault_headers(), verify=REQ_VERIFY, timeout=3)
        if r.status_code == 200:
            vault_secrets = len(r.json().get("data", {}).get("keys", []))
    except Exception:
        pass

    audit = run_audit_logic(users, local_kc_only)
    agences: dict[str, int] = {}
    for u in users:
        agences[u["agence"]] = agences.get(u["agence"], 0) + 1

    return {
        "kpis": {
            "total_identities": len(users),
            "active_identities": sum(1 for u in users if u["kc_enabled"]),
            "mfa_enrolled": sum(1 for u in users if u["mfa_enrolled"]),
            "audit_anomalies": len(audit),
            "vault_secrets": vault_secrets,
        },
        "agences": agences,
        "health": health,
    }


@app.get("/api/users")
def api_users(user: dict = Depends(require_reader)):
    users, _ = get_directory_snapshot()
    return {"users": users}


class CreateUserReq(BaseModel):
    uid: str
    prenom: str
    nom: str
    email: str
    agence: str
    role_groupe: str
    matricule: str = "BNK-2026-NEW"
    password: Optional[str] = None


@app.post("/api/users/provision")
def api_provision_user(req: CreateUserReq, user: dict = Depends(require_admin)):
    uid = req.uid.strip().lower()
    if not UID_RE.match(uid):
        raise HTTPException(status_code=400, detail="Format UID invalide (a-z, 0-9, ., _, - uniquement)")
    if req.agence not in ALLOWED_AGENCES:
        raise HTTPException(status_code=400, detail="Agence/OU non autorisée")
    if req.role_groupe not in ALLOWED_GROUPS:
        raise HTTPException(status_code=400, detail="Groupe RBAC non autorisé")

    temp_pw = (req.password or "").strip() or f"Sn!9{secrets.token_urlsafe(16)}Aa"
    if len(temp_pw) < 12:
        raise HTTPException(status_code=400, detail="Mot de passe temporaire trop court (12 caractères minimum)")

    conn = ldap_conn()
    try:
        if conn.search(BASE_DN, f"(uid={escape_filter_chars(uid)})"):
            raise HTTPException(status_code=400, detail=f"L'utilisateur {uid} existe déjà dans OpenLDAP.")

        ou_dn = f"ou=Admins,{BASE_DN}" if req.agence == "Admins" else f"ou={escape_rdn(req.agence)},ou=Agences,{BASE_DN}"
        user_dn = f"uid={escape_rdn(uid)},{ou_dn}"
        attrs = {
            "cn": f"{req.prenom.strip()} {req.nom.strip()}",
            "sn": req.nom.strip(),
            "givenName": req.prenom.strip(),
            "mail": req.email.strip(),
            "title": req.role_groupe,
            "employeeNumber": req.matricule.strip(),
            "userPassword": _hash_ssha(temp_pw),
        }
        if not conn.add(user_dn, ["inetOrgPerson"], attrs):
            raise HTTPException(status_code=500, detail="Erreur lors de la création OpenLDAP")

        group_dn = f"cn={escape_rdn(req.role_groupe)},ou=Groupes,{BASE_DN}"
        if not conn.modify(group_dn, {"member": [(MODIFY_ADD, [user_dn])]}):
            raise HTTPException(status_code=500, detail="Erreur lors de l'affectation au groupe OpenLDAP")
    finally:
        conn.unbind()

    h = kc_headers()
    trigger_kc_sync(h)
    us = requests.get(
        f"{KC_INTERNAL_URL}/admin/realms/{KC_REALM}/users",
        params={"username": uid, "exact": "true"},
        headers=h,
        verify=REQ_VERIFY,
        timeout=10,
    )
    us.raise_for_status()
    if us.json():
        kc_id = quote(str(us.json()[0]["id"]), safe="")
        req_actions = ["UPDATE_PASSWORD"]
        if req.role_groupe in PRIVILEGED_GROUPS:
            req_actions.append("CONFIGURE_TOTP")
        requests.put(
            f"{KC_INTERNAL_URL}/admin/realms/{KC_REALM}/users/{kc_id}",
            headers=h,
            json={"requiredActions": sorted(req_actions)},
            verify=REQ_VERIFY,
            timeout=10,
        ).raise_for_status()

    write_log("PROVISION", uid, "SUCCESS", f"Créé via Hub (Agence={req.agence}, Groupe={req.role_groupe})", actor=user["username"])
    return {"status": "ok", "message": f"Compte {uid} provisionné ({req.role_groupe}), mot de passe haché {{SSHA}} et actions Keycloak imposées."}


class MoveUserReq(BaseModel):
    uid: str
    new_group: str


@app.post("/api/users/move")
def api_move_user(req: MoveUserReq, user: dict = Depends(require_admin)):
    uid = req.uid.strip().lower()
    if not UID_RE.match(uid):
        raise HTTPException(status_code=400, detail="Format UID invalide")
    if req.new_group not in ALLOWED_GROUPS:
        raise HTTPException(status_code=400, detail="Groupe cible non autorisé")

    conn = ldap_conn()
    try:
        if not conn.search(BASE_DN, f"(uid={escape_filter_chars(uid)})", attributes=["uid"]):
            raise HTTPException(status_code=404, detail="Utilisateur introuvable")
        user_dn = conn.entries[0].entry_dn

        conn.search(f"ou=Groupes,{BASE_DN}", f"(member={escape_filter_chars(user_dn)})", attributes=["cn"])
        old_groups = []
        for g in list(conn.entries):
            old_groups.append(str(g.cn))
            if not conn.modify(g.entry_dn, {"member": [(MODIFY_DELETE, [user_dn])]}):
                raise HTTPException(status_code=500, detail="Erreur lors du retrait des anciens groupes")

        if not conn.modify(f"cn={escape_rdn(req.new_group)},ou=Groupes,{BASE_DN}", {"member": [(MODIFY_ADD, [user_dn])]}):
            raise HTTPException(status_code=500, detail="Erreur lors de l'ajout au nouveau groupe")
    finally:
        conn.unbind()

    h = kc_headers()
    trigger_kc_sync(h)
    write_log("MOVER", uid, "SUCCESS", f"Mutation RBAC : {old_groups} -> [{req.new_group}]", actor=user["username"])
    return {"status": "ok", "message": f"{uid} muté vers {req.new_group} (anciens groupes retirés)."}


@app.post("/api/users/{uid}/deprovision")
def api_deprovision_user(uid: str, user: dict = Depends(require_admin)):
    clean_uid = uid.strip().lower()
    if not UID_RE.match(clean_uid):
        raise HTTPException(status_code=400, detail="Format UID invalide")

    # 1. Désactiver Keycloak AVANT /logout + révoquer consents offline (anti-TOCTOU)
    h = kc_headers()
    us = requests.get(
        f"{KC_INTERNAL_URL}/admin/realms/{KC_REALM}/users",
        params={"username": clean_uid, "exact": "true"},
        headers=h,
        verify=REQ_VERIFY,
        timeout=10,
    )
    us.raise_for_status()
    if us.json():
        kc_id = quote(str(us.json()[0]["id"]), safe="")
        requests.put(
            f"{KC_INTERNAL_URL}/admin/realms/{KC_REALM}/users/{kc_id}",
            headers=h,
            json={"enabled": False},
            verify=REQ_VERIFY,
            timeout=10,
        ).raise_for_status()
        requests.post(
            f"{KC_INTERNAL_URL}/admin/realms/{KC_REALM}/users/{kc_id}/logout",
            headers=h,
            verify=REQ_VERIFY,
            timeout=10,
        ).raise_for_status()
        consents = requests.get(
            f"{KC_INTERNAL_URL}/admin/realms/{KC_REALM}/users/{kc_id}/consents",
            headers=h,
            verify=REQ_VERIFY,
            timeout=10,
        )
        consents.raise_for_status()
        for c in consents.json():
            cid = quote(str(c.get("clientId", "")), safe="")
            if cid:
                requests.delete(
                    f"{KC_INTERNAL_URL}/admin/realms/{KC_REALM}/users/{kc_id}/consents/{cid}",
                    headers=h,
                    verify=REQ_VERIFY,
                    timeout=10,
                ).raise_for_status()

    # 2. Retrait LDAP + verrouillage {SSHA}
    conn = ldap_conn()
    try:
        if conn.search(BASE_DN, f"(uid={escape_filter_chars(clean_uid)})", attributes=["uid"]):
            user_dn = conn.entries[0].entry_dn
            conn.search(f"ou=Groupes,{BASE_DN}", f"(member={escape_filter_chars(user_dn)})", attributes=["cn"])
            for g in list(conn.entries):
                conn.modify(g.entry_dn, {"member": [(MODIFY_DELETE, [user_dn])]})
            conn.modify(user_dn, {"userPassword": [(MODIFY_REPLACE, [_hash_ssha("LOCKED_" + secrets.token_hex(32))])]})
    finally:
        conn.unbind()

    write_log("DEPROVISION", clean_uid, "SUCCESS", "Keycloak désactivé, sessions/consents coupés, LDAP verrouillé", actor=user["username"])
    return {"status": "ok", "message": f"Compte {clean_uid} révoqué avec succès."}


@app.get("/api/audit")
def api_audit(user: dict = Depends(require_reader)):
    users, local_kc_only = get_directory_snapshot()
    findings = run_audit_logic(users, local_kc_only)
    write_log("AUDIT_IAM", "all_users", "COMPLETED", f"{len(findings)} anomalies détectées via Hub", actor=user["username"])
    return {"count": len(findings), "findings": findings}


@app.get("/api/vault/secrets")
def api_vault_list(user: dict = Depends(require_reader)):
    h = vault_headers()
    r = requests.request("LIST", f"{VAULT_URL}/v1/pam/metadata", headers=h, verify=REQ_VERIFY, timeout=5)
    if r.status_code != 200:
        return {"secrets": []}
    keys = r.json().get("data", {}).get("keys", [])
    items = []
    for k in keys:
        if not SECRET_NAME_RE.match(str(k)):
            continue
        meta = requests.get(f"{VAULT_URL}/v1/pam/metadata/{quote(k, safe='')}", headers=h, verify=REQ_VERIFY, timeout=5).json().get("data", {})
        items.append({"name": k, "current_version": meta.get("current_version", 1), "updated_time": meta.get("updated_time", "")})
    return {"secrets": items}


@app.get("/api/vault/secrets/{name}")
def api_vault_read(name: str, user: dict = Depends(require_admin)):
    if not SECRET_NAME_RE.match(name):
        raise HTTPException(status_code=400, detail="Nom de secret invalide")
    r = requests.get(f"{VAULT_URL}/v1/pam/data/{quote(name, safe='')}", headers=vault_headers(), verify=REQ_VERIFY, timeout=5)
    if r.status_code != 200:
        raise HTTPException(status_code=404, detail="Secret introuvable")
    write_log("PAM_SECRET_READ", f"pam/{name}", "SUCCESS", "Consultation d'un secret privilégié via Hub", actor=user["username"])
    return {"name": name, "data": r.json()["data"]["data"]}


@app.post("/api/vault/secrets/{name}/rotate")
def api_vault_rotate(name: str, user: dict = Depends(require_admin)):
    if not SECRET_NAME_RE.match(name):
        raise HTTPException(status_code=400, detail="Nom de secret invalide")
    h = vault_headers()
    safe_name = quote(name, safe="")
    r = requests.get(f"{VAULT_URL}/v1/pam/data/{safe_name}", headers=h, verify=REQ_VERIFY, timeout=5)
    if r.status_code != 200:
        raise HTTPException(status_code=404, detail="Secret introuvable")
    data = r.json()["data"]["data"]
    new_val = f"Rot#{secrets.token_urlsafe(18)}!"
    if "password" in data:
        data["password"] = new_val
    elif "api_key" in data:
        data["api_key"] = f"KEY-{secrets.token_hex(16).upper()}"
    else:
        data["secret"] = new_val
    data["last_rotated"] = datetime.now(timezone.utc).isoformat()
    requests.post(f"{VAULT_URL}/v1/pam/data/{safe_name}", headers=h, json={"data": data}, verify=REQ_VERIFY, timeout=5).raise_for_status()
    write_log("PAM_SECRET_ROTATE", f"pam/{name}", "SUCCESS", "Rotation de secret privilégié effectuée", actor=user["username"])
    return {"status": "ok", "message": f"Secret pam/{name} régénéré (nouvelle version créée dans Vault)."}


@app.post("/api/tests/run")
def api_run_tests(user: dict = Depends(require_admin)):
    results = []

    def rec(tid, title, expected, actual, passed):
        results.append({"id": tid, "title": title, "expected": str(expected), "actual": str(actual), "status": "PASS" if passed else "FAIL"})

    # T1: Accès anonyme Portail Agence
    r1 = requests.get(f"{PORTAIL_URL}/api/protected", verify=REQ_VERIFY, timeout=5)
    rec("T1", "Accès anonyme bloqué sur Portail Agence", 401, r1.status_code, r1.status_code == 401)

    # T2: Accès anonyme Console Validation
    r2 = requests.get(f"{VALIDATION_URL}/api/protected", verify=REQ_VERIFY, timeout=5)
    rec("T2", "Accès anonyme bloqué sur Console Validation", 401, r2.status_code, r2.status_code == 401)

    # T3: Vérifier via Keycloak Admin que fatou.diop est désactivée
    h = kc_headers()
    dep = requests.get(
        f"{KC_INTERNAL_URL}/admin/realms/{KC_REALM}/users",
        params={"username": "fatou.diop", "exact": "true"},
        headers=h,
        verify=REQ_VERIFY,
        timeout=5,
    )
    dep.raise_for_status()
    dep_disabled = bool(dep.json() and dep.json()[0].get("enabled") is False)
    rec("T3", "Compte déprovisionné (fatou.diop) désactivé dans Keycloak", True, dep_disabled, dep_disabled)

    # T4: Protection anti-brute-force active sur le realm
    realm_cfg = requests.get(f"{KC_INTERNAL_URL}/admin/realms/{KC_REALM}", headers=h, verify=REQ_VERIFY, timeout=5)
    realm_cfg.raise_for_status()
    bf_ok = bool(realm_cfg.json().get("bruteForceProtected") is True and realm_cfg.json().get("failureFactor", 99) <= 5)
    rec("T4", "Protection anti-brute-force active (failureFactor <= 5)", True, bf_ok, bf_ok)

    # T5: Flux ROPC désactivé sur portail-agence
    clients = requests.get(
        f"{KC_INTERNAL_URL}/admin/realms/{KC_REALM}/clients",
        params={"clientId": "portail-agence"},
        headers=h,
        verify=REQ_VERIFY,
        timeout=5,
    )
    clients.raise_for_status()
    ropc_off = bool(clients.json() and clients.json()[0].get("directAccessGrantsEnabled") is False)
    rec("T5", "Flux ROPC désactivé sur le client web portail-agence", True, ropc_off, ropc_off)

    # T6: Vault PAM rejette un jeton invalide
    r6 = requests.get(
        f"{VAULT_URL}/v1/pam/data/core-banking-db",
        headers={"X-Vault-Token": "invalid-test-token"},
        verify=REQ_VERIFY,
        timeout=5,
    )
    rec("T6", "Accès non autorisé au coffre-fort Vault bloqué", 403, r6.status_code, r6.status_code == 403)

    write_log("SECURITY_TESTS", KC_REALM, "COMPLETED", f"{sum(1 for x in results if x['status'] == 'PASS')}/{len(results)} PASS via Hub", actor=user["username"])
    return {"results": results}


@app.get("/api/logs")
def api_logs(limit: int = 40, user: dict = Depends(require_reader)):
    safe_limit = max(1, min(limit, 200))
    events = []
    seen_files: set[Path] = set()
    for base in (LOG_READ_DIR, LOG_WRITE_DIR):
        if not base.exists():
            continue
        for fpath in sorted(base.rglob("*.log")):
            resolved = fpath.resolve()
            if resolved in seen_files or not fpath.is_file():
                continue
            seen_files.add(resolved)
            try:
                for line in fpath.read_text(encoding="utf-8", errors="ignore").splitlines()[-safe_limit:]:
                    try:
                        events.append(json.loads(line))
                    except Exception:
                        pass
            except OSError:
                pass
    events.sort(key=lambda x: str(x.get("timestamp", "")), reverse=True)
    return {"events": events[:safe_limit]}


if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=APP_PORT)
