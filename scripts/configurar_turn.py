"""JoBi Share — configura o TURN da Cloudflare no config.json.

Pergunta o Turn Token ID e o API Token, confere na API da Cloudflare se valem,
grava o config.json (mantendo o resto do arquivo) e testa uma alocação TURN
real em cada endereço. O token não aparece na tela enquanto é digitado/colado.
"""
from __future__ import annotations

import asyncio
import getpass
import json
import logging
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import netcheck  # noqa: E402
from turn import CloudflareTurn, TurnService, has_turn  # noqa: E402

CONFIG = Path(os.environ.get("JOBI_CONFIG") or ROOT / "config.json")


def ask(prompt: str, secret: bool = False) -> str:
    if not sys.stdin.isatty():  # entrada redirecionada (testes, scripts)
        print(prompt, end="", flush=True)
        return sys.stdin.readline().strip()
    return (getpass.getpass(prompt) if secret else input(prompt)).strip()


async def validate(key_id: str, token: str) -> tuple[bool, str | None, list]:
    service = TurnService([CloudflareTurn(key_id, token)])
    try:
        servers = await service.ice_servers("configuracao")
        if not has_turn(servers):
            return False, service.last_error, []
        result = await netcheck.check_turn(service)
        return True, None, result["tests"]
    finally:
        await service.close()


def load_config() -> dict:
    if not CONFIG.is_file():
        return {}
    try:
        data = json.loads(CONFIG.read_text(encoding="utf-8-sig"))
    except (ValueError, OSError) as exc:
        print(f"\n  [aviso] {CONFIG.name} atual é inválido ({exc}); será recriado.")
        return {}
    return data if isinstance(data, dict) else {}


def main() -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass
    logging.getLogger("jobi-share.turn").setLevel(logging.ERROR)  # os erros já saem formatados aqui
    print("""
  Configurar o TURN da Cloudflare
  ───────────────────────────────
  No painel da Cloudflare: Realtime → TURN Server → Create.
  Copie os dois valores que aparecem (o API Token só é mostrado uma vez).
""")
    key_id = ask("  Turn Token ID: ")
    token = ask("  API Token (não aparece enquanto você cola; tecle Enter no fim): ", secret=True)
    if not key_id or not token:
        print("\n  [erro] Os dois valores são obrigatórios. Nada foi alterado.")
        return 1

    print("\n  Conferindo com a Cloudflare…")
    ok, error, tests = asyncio.run(validate(key_id, token))
    if not ok:
        print(f"  [erro] A Cloudflare não aceitou: {error}")
        print("  Confira se copiou o Turn Token ID e o API Token da mesma chave. Nada foi alterado.")
        return 1

    data = load_config()
    replaced = "turn" in data
    data["turn"] = {"provider": "cloudflare", "keyId": key_id, "apiToken": token}
    CONFIG.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"  ✓ Credenciais aceitas e gravadas em {CONFIG.name}" + (" (substituiu o TURN anterior)." if replaced else "."))

    print("\n  Testando a retransmissão nesta rede:")
    working = 0
    for url, res in tests:
        if res["ok"]:
            working += 1
            print(f"    ✓ {url}")
        else:
            print(f"    ✗ {url}  →  {res['error']}")
    if working:
        print("\n  Pronto! Abra o JoBi Share pelo Iniciar.bat: se a conexão direta falhar,")
        print("  o vídeo passa pelo TURN. O terminal mostra \"TURN pronto (Cloudflare)\".\n")
        return 0
    if any("recusadas" in res.get("error", "") for _, res in tests):
        print("\n  [aviso] A Cloudflare emitiu as credenciais, mas o TURN as recusou.")
        print("  Espere alguns minutos e rode o \"Diagnostico de rede.bat\" de novo.\n")
    else:
        print("\n  [aviso] As credenciais valem, mas nenhum endereço TURN respondeu desta rede.")
        print("  Talvez um firewall bloqueie as portas 3478, 80, 443 e 5349. Quem assiste de")
        print("  outra rede ainda pode conseguir usar o TURN.\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
