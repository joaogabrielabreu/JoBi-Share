"""JoBi Share — servidores TURN (retransmissão quando a conexão direta falha).

O WebRTC sempre tenta primeiro a rota direta (P2P). Quando as redes dos dois
lados não deixam (CGNAT, NAT simétrico de rede móvel, firewall corporativo),
o navegador usa o TURN: um servidor que só repassa os pacotes. Eles já saem
cifrados do navegador (DTLS-SRTP), então o TURN não lê nem altera o conteúdo,
e o código de segurança (SAS) continua detectando qualquer intermediário.

As credenciais são temporárias e só são entregues pela sinalização a quem
está numa sala aberta neste PC (anfitrião local + espectadores aprovados).
Elas nunca aparecem em /api/config, que é público pelo túnel.

Provedores aceitos no config.json, chave "turn":

  {"provider": "cloudflare", "keyId": "...", "apiToken": "..."}
  {"provider": "coturn", "urls": ["turn:seu-servidor:3478"], "secret": "..."}
  {"provider": "static", "urls": ["turn:..."], "username": "...", "credential": "..."}

A Cloudflare também pode vir das variáveis JOBI_TURN_KEY_ID e JOBI_TURN_API_TOKEN.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import logging
import os
import re
import time

import aiohttp

log = logging.getLogger("jobi-share.turn")

CLOUDFLARE_API = "https://rtc.live.cloudflare.com/v1/turn/keys/{key}/credentials/generate-ice-servers"
DEFAULT_TTL = 24 * 3600
MIN_TTL, MAX_TTL = 10 * 60, 7 * 24 * 3600
RETRY_AFTER_ERROR = 60  # segundos sem tentar de novo depois de uma falha do provedor
REUSE_FOR = 3600  # credenciais remotas são reaproveitadas por no máximo 1 h

_PORT_RE = re.compile(r":(\d+)(?:\?|$)")


class TurnConfigError(ValueError):
    """config.json com a seção "turn" incompleta ou inválida."""


class TurnError(RuntimeError):
    """O provedor não entregou credenciais (rede, token, cota...)."""


def as_list(value) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, (list, tuple)):
        return [v for v in value if isinstance(v, str)]
    return []


def is_turn_url(url: str) -> bool:
    return url.startswith(("turn:", "turns:"))


def has_turn(servers: list[dict]) -> bool:
    return any(is_turn_url(u) for s in servers for u in as_list(s.get("urls")))


def _browser_usable(url: str) -> bool:
    # Navegadores bloqueiam a porta 53: a URL só ficaria esperando o tempo limite.
    m = _PORT_RE.search(url)
    return not (m and m.group(1) == "53")


def normalize_servers(raw) -> list[dict]:
    """Aceita lista ou objeto único (formatos da API) e devolve RTCIceServer limpos."""
    if isinstance(raw, dict):
        raw = [raw]
    out = []
    for item in raw if isinstance(raw, list) else []:
        if not isinstance(item, dict):
            continue
        urls = [u for u in as_list(item.get("urls") or item.get("url")) if _browser_usable(u)]
        if not urls:
            continue
        entry: dict = {"urls": urls}
        for key in ("username", "credential"):
            if item.get(key) is not None:
                entry[key] = str(item[key])
        out.append(entry)
    return out


def _ttl(value) -> int:
    try:
        ttl = int(value) if value is not None else DEFAULT_TTL
    except (TypeError, ValueError):
        raise TurnConfigError(f'"ttl" deve ser um número de segundos (recebido: {value!r})') from None
    return max(MIN_TTL, min(MAX_TTL, ttl))


# --------------------------------------------------------------------------- #
# Provedores
# --------------------------------------------------------------------------- #


class CloudflareTurn:
    """Cloudflare Realtime TURN: gera credenciais temporárias pela API."""

    label = "Cloudflare"

    def __init__(self, key_id: str, api_token: str, ttl: int = DEFAULT_TTL):
        self.key_id = key_id
        self.api_token = api_token
        self.ttl = ttl
        self._cache: list[dict] | None = None
        self._reuse_until = 0.0
        self._expires_at = 0.0
        self._failed_at = 0.0
        self._failure: str | None = None
        self._lock = asyncio.Lock()

    async def get(self, http: aiohttp.ClientSession, tag: str) -> list[dict]:
        async with self._lock:
            now = time.time()
            if self._cache and now < self._reuse_until:
                return self._cache
            if now - self._failed_at < RETRY_AFTER_ERROR:
                stale = self._stale(now)
                if stale or not self._failure:
                    return stale
                raise TurnError(self._failure)  # mesma falha, sem chamar a API de novo
            try:
                servers = await self._fetch(http)
            except Exception as exc:
                self._failed_at, self._failure = now, str(exc)
                if self._stale(now):
                    log.warning("TURN Cloudflare: falha ao renovar, usando as credenciais anteriores")
                    return self._stale(now)
                raise
            self._failure = None
            self._cache = servers
            self._expires_at = now + self.ttl
            self._reuse_until = now + min(REUSE_FOR, self.ttl / 4)
            return servers

    def _stale(self, now: float) -> list[dict]:
        # Credenciais antigas só servem se ainda tiverem bastante validade.
        if self._cache and self._expires_at - now > min(3 * 3600, self.ttl / 2):
            return self._cache
        return []

    async def _fetch(self, http: aiohttp.ClientSession) -> list[dict]:
        url = CLOUDFLARE_API.format(key=self.key_id)
        headers = {"Authorization": f"Bearer {self.api_token}"}
        try:
            async with http.post(
                url, json={"ttl": self.ttl}, headers=headers, timeout=aiohttp.ClientTimeout(total=8)
            ) as resp:
                if resp.status in (401, 403):
                    raise TurnError(f"keyId ou apiToken recusados pela Cloudflare (HTTP {resp.status})")
                if resp.status == 404:
                    raise TurnError("keyId não encontrado na Cloudflare (HTTP 404)")
                if resp.status >= 400:
                    body = (await resp.text())[:200]
                    raise TurnError(f"Cloudflare respondeu HTTP {resp.status}: {body}")
                data = await resp.json(content_type=None)
        except (aiohttp.ClientError, asyncio.TimeoutError) as exc:
            raise TurnError(f"sem acesso à API da Cloudflare ({exc.__class__.__name__})") from exc
        servers = normalize_servers(data.get("iceServers") if isinstance(data, dict) else None)
        if not has_turn(servers):
            raise TurnError("a Cloudflare respondeu sem servidores TURN")
        return servers


class CoturnTurn:
    """coturn (ou compatível) com use-auth-secret: credenciais HMAC geradas aqui mesmo."""

    label = "coturn"

    def __init__(self, urls: list[str], secret: str, ttl: int = DEFAULT_TTL):
        self.urls = urls
        self.secret = secret
        self.ttl = ttl

    async def get(self, http, tag: str) -> list[dict]:
        username = f"{int(time.time()) + self.ttl}:{tag}"
        digest = hmac.new(self.secret.encode(), username.encode(), hashlib.sha1).digest()
        return [{"urls": self.urls, "username": username, "credential": base64.b64encode(digest).decode()}]


class StaticTurn:
    """Usuário e senha fixos. Prefira cloudflare ou coturn: aqui a senha não expira."""

    label = "TURN fixo"

    def __init__(self, servers: list[dict]):
        self.servers = servers

    async def get(self, http, tag: str) -> list[dict]:
        return self.servers


Provider = CloudflareTurn | CoturnTurn | StaticTurn


def provider_from_config(cfg: dict | None, env=os.environ) -> Provider | None:
    """Monta o provedor a partir da seção "turn" do config.json (ou das variáveis)."""
    if not cfg:
        key, token = env.get("JOBI_TURN_KEY_ID"), env.get("JOBI_TURN_API_TOKEN")
        return CloudflareTurn(key.strip(), token.strip()) if key and token else None
    if not isinstance(cfg, dict):
        raise TurnConfigError('"turn" deve ser um objeto, por exemplo {"provider": "cloudflare", ...}')
    kind = str(cfg.get("provider", "")).strip().lower()
    ttl = _ttl(cfg.get("ttl"))
    if kind == "cloudflare":
        key = cfg.get("keyId") or env.get("JOBI_TURN_KEY_ID")
        token = cfg.get("apiToken") or env.get("JOBI_TURN_API_TOKEN")
        if not isinstance(key, str) or not isinstance(token, str) or not key.strip() or not token.strip():
            raise TurnConfigError('cloudflare precisa de "keyId" e "apiToken"')
        return CloudflareTurn(key.strip(), token.strip(), ttl)
    if kind in ("coturn", "secret", "rest"):
        urls = [u for u in as_list(cfg.get("urls")) if is_turn_url(u)]
        secret = cfg.get("secret")
        if not urls or not isinstance(secret, str) or not secret:
            raise TurnConfigError('coturn precisa de "urls" (turn:/turns:) e "secret" (static-auth-secret)')
        return CoturnTurn(urls, secret, ttl)
    if kind == "static":
        servers = normalize_servers([cfg])
        if not has_turn(servers) or "username" not in servers[0] or "credential" not in servers[0]:
            raise TurnConfigError('static precisa de "urls" (turn:/turns:), "username" e "credential"')
        return StaticTurn(servers)
    raise TurnConfigError(f'provedor TURN desconhecido: {kind or "(vazio)"} — use cloudflare, coturn ou static')


# --------------------------------------------------------------------------- #
# Serviço usado pelo servidor
# --------------------------------------------------------------------------- #


class TurnService:
    def __init__(self, providers: list[Provider]):
        self.providers = providers
        self.ok: bool | None = None  # None = ainda não testado
        self.last_error: str | None = None
        self._http: aiohttp.ClientSession | None = None

    @property
    def enabled(self) -> bool:
        return bool(self.providers)

    @property
    def label(self) -> str:
        return " + ".join(p.label for p in self.providers)

    async def ice_servers(self, tag: str = "jobi") -> list[dict]:
        """Servidores TURN com credenciais válidas. Lista vazia se nada funcionar."""
        if not self.providers:
            return []
        if self._http is None or self._http.closed:
            self._http = aiohttp.ClientSession()
        tag = re.sub(r"[^A-Za-z0-9_-]", "", tag)[:48] or "jobi"
        results = await asyncio.gather(*(p.get(self._http, tag) for p in self.providers), return_exceptions=True)
        servers: list[dict] = []
        errors = []
        for provider, result in zip(self.providers, results):
            if isinstance(result, BaseException):
                errors.append(f"{provider.label}: {result}")
            else:
                servers.extend(result)
        ok = has_turn(servers)
        error = "; ".join(errors) or (None if ok else "nenhuma credencial válida")
        if error and error != self.last_error:
            log.warning("TURN indisponível: %s", error)
        elif ok and self.ok is False:
            log.info("TURN voltou a funcionar")
        self.ok, self.last_error = ok, error
        return servers

    async def close(self) -> None:
        if self._http is not None:
            await self._http.close()
            self._http = None
