from __future__ import annotations

import json
from pathlib import Path

import msal
import requests

CONFIG = Path("graph_config.json")
TOKEN_CACHE = Path("keys/token_cache.bin")


def load_config() -> dict:
    """Lee tenant/client/scopes desde graph_config.json."""
    if not CONFIG.exists():
        raise RuntimeError("Falta graph_config.json. Guarda la configuración primero.")
    return json.loads(CONFIG.read_text(encoding="utf-8"))


def save_config(tenant_id: str, client_id: str, scopes: list[str] | None = None):
    """Guarda tenant/client y scopes (si no se indican, usa permisos comunes de auditoría/lectura)."""
    CONFIG.write_text(
        json.dumps(
            {
                "tenant_id": tenant_id,
                "client_id": client_id,
                "scopes": scopes
                or ["AuditLog.Read.All", "Mail.Read", "Files.Read.All", "Sites.Read.All", "User.Read"],
            },
            indent=2,
        ),
        encoding="utf-8",
    )


def _public_app(conf: dict):
    cache = msal.SerializableTokenCache()
    if TOKEN_CACHE.exists():
        cache.deserialize(TOKEN_CACHE.read_text())
    app = msal.PublicClientApplication(
        conf["client_id"],
        authority=f"https://login.microsoftonline.com/{conf['tenant_id']}",
        token_cache=cache,
    )
    return app, cache


def device_login() -> str:
    """
    Inicia el flujo de dispositivo (Device Code) y guarda el token en 'keys/token_cache.bin'.
    Devuelve el access_token.
    """
    conf = load_config()
    app, cache = _public_app(conf)
    flow = app.initiate_device_flow(scopes=["https://graph.microsoft.com/.default"])
    if "user_code" not in flow:
        raise RuntimeError("No se pudo iniciar el flujo de dispositivo.")
    print("=== AUTORIZA ESTE DISPOSITIVO ===")
    print("URL:", flow["verification_uri"])
    print("Código:", flow["user_code"])
    result = app.acquire_token_by_device_flow(flow)  # bloquea hasta autorizar
    TOKEN_CACHE.parent.mkdir(parents=True, exist_ok=True)
    TOKEN_CACHE.write_text(app.token_cache.serialize())
    if "access_token" not in result:
        raise RuntimeError("Sin access_token (¿faltan permisos o consentimiento?)")
    return result["access_token"]


def get_token_silent() -> str:
    """Intenta renovar/obtener token de forma silenciosa desde la caché. Si no, lanza Device Code."""
    conf = load_config()
    app, cache = _public_app(conf)
    accounts = app.get_accounts()
    if accounts:
        result = app.acquire_token_silent(scopes=["https://graph.microsoft.com/.default"], account=accounts[0])
        if result and "access_token" in result:
            TOKEN_CACHE.parent.mkdir(parents=True, exist_ok=True)
            TOKEN_CACHE.write_text(app.token_cache.serialize())
            return result["access_token"]
    return device_login()


def graph_get(url: str, params: dict | None = None) -> dict:
    """
    Llama a cualquier URL absoluta de Microsoft Graph y devuelve JSON.
    Ej.: graph_get("https://graph.microsoft.com/v1.0/me")
    """
    token = get_token_silent()
    headers = {"Authorization": f"Bearer {token}"}
    r = requests.get(url, headers=headers, params=params, timeout=60)
    r.raise_for_status()
    return r.json()