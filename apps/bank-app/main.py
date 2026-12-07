import base64
import hashlib
import hmac
import html
import json
import os
import secrets
import ssl
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlencode, urlparse

import httpx
import jwt
import uvicorn
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse


def _read_secret(env_key: str, file_env_key: str) -> str:
    """Lit un secret depuis un fichier monté (*_FILE) ou une variable d'env (fail-closed)."""
    file_path = os.getenv(file_env_key, "").strip()
    if file_path:
        path = Path(file_path)
        if not path.is_file():
            raise RuntimeError(f"Fichier secret introuvable pour {file_env_key}: {file_path}")
        value = path.read_text(encoding="utf-8").strip()
        if value:
            return value
    value = os.getenv(env_key, "").strip()
    if not value:
        raise RuntimeError(f"Secret obligatoire absent : définir {file_env_key} ou {env_key}")
    return value


def _validate_url(url: str, name: str, allow_http_dev: bool) -> str:
    parsed = urlparse(url)
    if parsed.scheme not in ("https", "http") or not parsed.hostname:
        raise RuntimeError(f"URL invalide pour {name}: {url}")
    if parsed.scheme != "https" and not allow_http_dev:
        raise RuntimeError(f"HTTPS obligatoire hors développement pour {name}: {url}")
    return url.rstrip("/")


IS_DEV = os.getenv("APP_ENV", "").strip() == "development"
COOKIE_SECURE = not IS_DEV

APP_NAME = os.getenv("APP_NAME", "SENBANK App")
APP_PORT = int(os.getenv("APP_PORT", "8001"))
REQUIRED_ROLES = [r.strip() for r in os.getenv("REQUIRED_ROLES", "").split(",") if r.strip()]
FORBIDDEN_ROLES = [r.strip() for r in os.getenv("FORBIDDEN_ROLES", "").split(",") if r.strip()]
REQUIRE_MFA = os.getenv("REQUIRE_MFA", "false").strip().lower() == "true"

KC_INTERNAL_URL = _validate_url(
    os.getenv("KC_INTERNAL_URL", "https://keycloak:8443"),
    "KC_INTERNAL_URL",
    IS_DEV,
)
KC_PUBLIC_URL = _validate_url(
    os.getenv("KC_PUBLIC_URL", "https://localhost:8443"),
    "KC_PUBLIC_URL",
    IS_DEV,
)
KC_REALM = os.getenv("KC_REALM", "senbank")
CLIENT_ID = os.getenv("CLIENT_ID", "portail-agence")
CLIENT_SECRET = _read_secret("CLIENT_SECRET", "CLIENT_SECRET_FILE")
SESSION_SIGNING_KEY = _read_secret("SESSION_SIGNING_KEY", "SESSION_SIGNING_KEY_FILE")

REDIRECT_URI = _validate_url(
    os.getenv("REDIRECT_URI", f"https://localhost:{APP_PORT}/callback"),
    "REDIRECT_URI",
    IS_DEV,
)
_redirect_parsed = urlparse(REDIRECT_URI)
APP_PUBLIC_ORIGIN = f"{_redirect_parsed.scheme}://{_redirect_parsed.netloc}"

LOG_FILE = os.getenv("LOG_FILE", "/var/log/iam/apps.log")
CA_BUNDLE_PATH = os.getenv("REQUESTS_CA_BUNDLE", "").strip() or None
HTTPX_VERIFY: str | bool = CA_BUNDLE_PATH if CA_BUNDLE_PATH else True

EXPECTED_ISSUER = f"{KC_PUBLIC_URL}/realms/{KC_REALM}"
JWKS_URL = f"{KC_INTERNAL_URL}/realms/{KC_REALM}/protocol/openid-connect/certs"
TOKEN_URL = f"{KC_INTERNAL_URL}/realms/{KC_REALM}/protocol/openid-connect/token"
USERINFO_URL = f"{KC_INTERNAL_URL}/realms/{KC_REALM}/protocol/openid-connect/userinfo"

SSL_CTX = ssl.create_default_context(cafile=CA_BUNDLE_PATH)
JWK_CLIENT = jwt.PyJWKClient(JWKS_URL, cache_keys=True, lifespan=300, ssl_context=SSL_CTX)

app = FastAPI(title=APP_NAME, docs_url="/docs" if IS_DEV else None, redoc_url=None)


@app.middleware("http")
async def security_headers_middleware(request: Request, call_next):
    response = await call_next(request)
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'"
    )
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store"
    if not IS_DEV:
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response


def log_event(event: str, username: str, roles: list, status: str, detail: str, ip: str):
    log_dir = os.path.dirname(LOG_FILE)
    if log_dir:
        os.makedirs(log_dir, exist_ok=True)
    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "service": CLIENT_ID,
        "event": event,
        "username": username,
        "roles": roles,
        "status": status,
        "detail": detail,
        "client_ip": ip,
    }
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(json.dumps(record, ensure_ascii=False) + "\n")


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
        raise HTTPException(status_code=400, detail="Payload de transaction OIDC corrompu")
    if time.time() > float(data.get("exp", 0)):
        raise HTTPException(status_code=400, detail="Transaction OIDC expirée")
    return data


def _pkce_challenge(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def extract_token(request: Request) -> str | None:
    auth = request.headers.get("Authorization", "")
    if auth.startswith("Bearer "):
        return auth.split(" ", 1)[1].strip()
    return request.cookies.get("access_token")


def _verify_session_active(token: str, username: str, ip: str) -> None:
    """Vérifie auprès de Keycloak que le jeton/la session n'a pas été révoqué."""
    try:
        r = httpx.get(
            USERINFO_URL,
            headers={"Authorization": f"Bearer {token}"},
            verify=HTTPX_VERIFY,
            timeout=5,
        )
    except httpx.HTTPError:
        log_event("ACCESS_DENIED", username, [], "503", "Vérification révocation Keycloak indisponible", ip)
        raise HTTPException(status_code=503, detail="Service d'authentification temporairement indisponible")
    if r.status_code != 200:
        log_event("ACCESS_DENIED", username, [], "401", "Session révoquée ou jeton inactif", ip)
        raise HTTPException(status_code=401, detail="Session expirée ou révoquée")


def verify_and_authorize(token: str, ip: str) -> dict:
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
    except jwt.PyJWTError as exc:
        log_event("ACCESS_DENIED", "unknown", [], "401", f"Jeton invalide: {type(exc).__name__}", ip)
        raise HTTPException(status_code=401, detail="Jeton JWT invalide ou expiré")

    username = str(claims.get("preferred_username", "unknown"))
    azp = claims.get("azp")
    if azp != CLIENT_ID:
        log_event("ACCESS_DENIED", username, [], "401", f"Client autorisé (azp={azp}) non conforme", ip)
        raise HTTPException(status_code=401, detail="Jeton émis pour un autre client")

    _verify_session_active(token, username, ip)

    roles = claims.get("realm_access", {}).get("roles", [])
    if not isinstance(roles, list):
        roles = []

    if REQUIRE_MFA:
        amr = claims.get("amr", []) or []
        acr = str(claims.get("acr", ""))
        mfa_ok = ("otp" in amr or "mfa" in amr or acr in {"2", "mfa", "urn:keycloak:acr:mfa"})
        if not mfa_ok:
            log_event("MFA_REQUIRED", username, roles, "403", f"MFA requis absent (acr={acr}, amr={amr})", ip)
            raise HTTPException(status_code=403, detail="Authentification multi-facteur (MFA) requise")

    # Séparation des tâches (SoD) : refus inconditionnel prioritaire sur tout rôle autorisé
    for bad_role in FORBIDDEN_ROLES:
        if bad_role in roles:
            log_event("SOD_BLOCK", username, roles, "403", f"Rôle interdit ({bad_role}) sur {CLIENT_ID}", ip)
            raise HTTPException(status_code=403, detail="Accès refusé par politique de séparation des tâches")

    if not any(req in roles for req in REQUIRED_ROLES):
        log_event("RBAC_DENIED", username, roles, "403", f"Rôle requis manquant ({REQUIRED_ROLES})", ip)
        raise HTTPException(status_code=403, detail="Accès refusé : privilèges insuffisants")

    log_event("ACCESS_GRANTED", username, roles, "200", f"Accès autorisé à {CLIENT_ID}", ip)
    return {"username": username, "roles": roles, "email": str(claims.get("email", ""))}


@app.get("/", response_class=HTMLResponse)
def home(request: Request):
    safe_app_name = html.escape(APP_NAME)
    safe_realm = html.escape(KC_REALM)
    token = extract_token(request)
    if not token:
        return HTMLResponse(
            f"""<!DOCTYPE html><html lang="fr"><body style="font-family:sans-serif;max-width:650px;margin:50px auto;">
            <h2>{safe_app_name}</h2>
            <p>Authentification SSO requise via Keycloak (Realm <b>{safe_realm}</b>).</p>
            <a href="/login" style="padding:10px 18px;background:#1e3a8a;color:#fff;text-decoration:none;border-radius:6px;">Se connecter avec SSO Keycloak</a>
            </body></html>""",
            status_code=401,
        )
    user = verify_and_authorize(token, request.client.host if request.client else "unknown")
    safe_user = html.escape(user["username"])
    safe_email = html.escape(user["email"])
    safe_roles = ", ".join(html.escape(str(r)) for r in user["roles"])
    return HTMLResponse(
        f"""<!DOCTYPE html><html lang="fr"><body style="font-family:sans-serif;max-width:650px;margin:50px auto;">
        <h2>{safe_app_name}</h2>
        <p style="color:green;"><b>Accès autorisé via SSO Keycloak</b></p>
        <ul>
            <li><b>Utilisateur :</b> {safe_user}</li>
            <li><b>Email :</b> {safe_email}</li>
            <li><b>Rôles actifs :</b> {safe_roles}</li>
        </ul>
        <p><a href="/logout">Se déconnecter (Single Logout)</a></p>
        </body></html>"""
    )


@app.get("/api/protected")
def api_protected(request: Request):
    token = extract_token(request)
    if not token:
        log_event("ACCESS_DENIED", "anonymous", [], "401", "Aucun jeton fourni", request.client.host if request.client else "unknown")
        raise HTTPException(status_code=401, detail="Authentification requise")
    user = verify_and_authorize(token, request.client.host if request.client else "unknown")
    return {"status": "authorized", "app": APP_NAME, "user": user}


@app.get("/login")
def login(request: Request):
    req_host = request.headers.get("host", "")
    expected_host = urlparse(APP_PUBLIC_ORIGIN).netloc
    if req_host and expected_host and req_host != expected_host:
        return RedirectResponse(f"{APP_PUBLIC_ORIGIN}/login", status_code=302)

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
        "oidc_tx",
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
    ip = request.client.host if request.client else "unknown"
    tx_data = _verify_oidc_tx(request.cookies.get("oidc_tx", ""))
    if not hmac.compare_digest(state, str(tx_data.get("state", ""))):
        log_event("OIDC_CSRF", "unknown", [], "400", "Paramètre state OIDC invalide", ip)
        raise HTTPException(status_code=400, detail="Paramètre state OIDC invalide")

    try:
        r = httpx.post(
            TOKEN_URL,
            data={
                "grant_type": "authorization_code",
                "client_id": CLIENT_ID,
                "client_secret": CLIENT_SECRET,
                "code": code,
                "redirect_uri": REDIRECT_URI,
                "code_verifier": tx_data["code_verifier"],
            },
            verify=HTTPX_VERIFY,
            timeout=10,
        )
    except httpx.HTTPError:
        log_event("OIDC_ERROR", "unknown", [], "502", "Erreur réseau échange OIDC", ip)
        raise HTTPException(status_code=502, detail="Erreur lors de l'échange OIDC")

    if r.status_code != 200:
        log_event("OIDC_ERROR", "unknown", [], "400", f"Échec échange OIDC (HTTP {r.status_code})", ip)
        raise HTTPException(status_code=400, detail="Échec de l'authentification OIDC")

    tokens = r.json()
    id_token = tokens.get("id_token")
    access_token = tokens.get("access_token")
    if not id_token or not access_token:
        raise HTTPException(status_code=400, detail="Réponse OIDC incomplète")

    try:
        id_signing_key = JWK_CLIENT.get_signing_key_from_jwt(id_token)
        id_claims = jwt.decode(
            id_token,
            id_signing_key.key,
            algorithms=["RS256"],
            audience=CLIENT_ID,
            issuer=EXPECTED_ISSUER,
            options={"require": ["exp", "iss", "sub", "aud", "nonce"]},
        )
    except jwt.PyJWTError as exc:
        log_event("OIDC_ERROR", "unknown", [], "400", f"id_token invalide: {type(exc).__name__}", ip)
        raise HTTPException(status_code=400, detail="Jeton d'identité OIDC invalide")

    if not hmac.compare_digest(str(id_claims.get("nonce", "")), str(tx_data.get("nonce", ""))):
        log_event("OIDC_REPLAY", "unknown", [], "400", "Nonce OIDC invalide", ip)
        raise HTTPException(status_code=400, detail="Nonce OIDC invalide")

    resp = RedirectResponse(url="/", status_code=302)
    resp.delete_cookie("oidc_tx", path="/callback")
    resp.set_cookie(
        "access_token",
        access_token,
        httponly=True,
        secure=COOKIE_SECURE,
        samesite="lax",
    )
    resp.set_cookie(
        "id_token",
        id_token,
        httponly=True,
        secure=COOKIE_SECURE,
        samesite="lax",
        path="/logout",
    )
    return resp


@app.get("/logout")
def logout(request: Request):
    logout_params = {
        "client_id": CLIENT_ID,
        "post_logout_redirect_uri": f"{APP_PUBLIC_ORIGIN}/",
    }
    id_token = request.cookies.get("id_token")
    if id_token:
        logout_params["id_token_hint"] = id_token

    resp = RedirectResponse(
        url=f"{KC_PUBLIC_URL}/realms/{KC_REALM}/protocol/openid-connect/logout?{urlencode(logout_params)}",
        status_code=302,
    )
    resp.delete_cookie("access_token")
    resp.delete_cookie("id_token", path="/logout")
    resp.delete_cookie("oidc_tx", path="/callback")
    return resp


if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=APP_PORT)
