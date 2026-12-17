"""Google OpenID Connect: Authorization Code + PKCE (A4), id_token tekshiruvi (A5), state (A6).

Tayyor auth-servis ishlatilmaydi - butun oqim shu faylda ochiq ko'rinadi.
"""
import base64
import hashlib
import hmac
import secrets
from urllib.parse import urlencode

import jwt
import requests

AUTH_ENDPOINT = "https://accounts.google.com/o/oauth2/v2/auth"
TOKEN_ENDPOINT = "https://oauth2.googleapis.com/token"
JWKS_URI = "https://www.googleapis.com/oauth2/v3/certs"
VALID_ISSUERS = ("https://accounts.google.com", "accounts.google.com")
SCOPE = "openid email profile"

_jwks_client = None


class IdTokenError(Exception):
    pass


def get_jwks_client():
    global _jwks_client
    if _jwks_client is None:
        _jwks_client = jwt.PyJWKClient(JWKS_URI, cache_keys=True, lifespan=3600)
    return _jwks_client


# ---------------------------------------------------------------------------
# 2-qadam: state, nonce, code_verifier yaratish va Google'ga yo'naltirish URL'i
# ---------------------------------------------------------------------------
def new_pkce_pair() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(64)  # 86 belgi (43..128 oralig'ida)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    return verifier, challenge


def build_auth_request(client_id: str, redirect_uri: str) -> tuple[str, dict]:
    state = secrets.token_urlsafe(32)
    nonce = secrets.token_urlsafe(32)
    verifier, challenge = new_pkce_pair()
    params = {
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "response_type": "code",
        "scope": SCOPE,
        "state": state,
        "nonce": nonce,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "prompt": "select_account",
    }
    return f"{AUTH_ENDPOINT}?{urlencode(params)}", {
        "state": state, "nonce": nonce, "code_verifier": verifier,
    }


# ---------------------------------------------------------------------------
# 5-qadam: state solishtirish (CSRF'ga qarshi)
# ---------------------------------------------------------------------------
def state_matches(received: str | None, expected: str | None) -> bool:
    if not received or not expected:
        return False
    return hmac.compare_digest(received, expected)


# ---------------------------------------------------------------------------
# 6-7-qadam: code + code_verifier -> token endpoint
# ---------------------------------------------------------------------------
def exchange_code(code: str, code_verifier: str, client_id: str, client_secret: str,
                  redirect_uri: str) -> dict:
    resp = requests.post(TOKEN_ENDPOINT, data={
        "grant_type": "authorization_code",
        "code": code,
        "code_verifier": code_verifier,
        "client_id": client_id,
        "client_secret": client_secret,
        "redirect_uri": redirect_uri,
    }, timeout=10)
    if resp.status_code != 200:
        raise IdTokenError(f"token endpoint xatosi: HTTP {resp.status_code}")
    data = resp.json()
    if "id_token" not in data:
        raise IdTokenError("javobda id_token yo'q")
    return data


# ---------------------------------------------------------------------------
# 8-qadam: id_token'ni TO'LIQ tekshirish
# ---------------------------------------------------------------------------
def verify_id_token(id_token: str, client_id: str, expected_nonce: str, jwks_client=None) -> dict:
    jwks_client = jwks_client or get_jwks_client()
    try:
        header = jwt.get_unverified_header(id_token)
    except jwt.PyJWTError as e:
        raise IdTokenError(f"token formati noto'g'ri: {e.__class__.__name__}")
    # alg qat'iy: faqat RS256 ('none' va HS256 almashtirish hujumlariga qarshi)
    if header.get("alg") != "RS256":
        raise IdTokenError("ruxsat etilmagan alg")
    try:
        signing_key = jwks_client.get_signing_key_from_jwt(id_token)   # kid bo'yicha JWKS kaliti
        claims = jwt.decode(
            id_token,
            key=signing_key.key,
            algorithms=["RS256"],                  # imzo tekshiruvi
            audience=client_id,                    # aud == bizning client_id
            options={"require": ["iss", "aud", "exp", "iat", "sub"]},
            leeway=60,                             # exp (soat farqi uchun 60 s)
        )
    except jwt.PyJWTError as e:
        raise IdTokenError(f"imzo/claim xatosi: {e.__class__.__name__}")
    if claims.get("iss") not in VALID_ISSUERS:
        raise IdTokenError("iss noto'g'ri")
    if "azp" in claims and claims["azp"] != client_id:
        raise IdTokenError("azp noto'g'ri")
    if not expected_nonce or not hmac.compare_digest(str(claims.get("nonce", "")), expected_nonce):
        raise IdTokenError("nonce mos emas (replay?)")
    if claims.get("email_verified") is not True:
        raise IdTokenError("email tasdiqlanmagan")
    if not claims.get("email"):
        raise IdTokenError("email yo'q")
    return claims
