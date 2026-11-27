"""JoBi Share — diagnóstico de rede.  Uso:  python server.py --check

Mede o que decide se a conexão direta (P2P) funciona e testa o TURN de verdade:

  1. CGNAT: a operadora divide o seu IP público com outros clientes?
  2. IPv6: com IPv6 público não há NAT, e a rota direta quase sempre funciona.
  3. Mapeamento do NAT (STUN): a porta externa muda conforme o destino?
  4. Filtragem do NAT (RFC 5780): aceita pacotes de quem você ainda não contatou?
  5. TURN: obtém as credenciais e faz uma alocação real em cada endereço.
"""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import ipaddress
import os
import re
import socket
import ssl
import struct
import subprocess
import sys
import time

from turn import TurnService, as_list, is_turn_url

MAGIC = 0x2112A442
BINDING, ALLOCATE, REFRESH = 0x0001, 0x0003, 0x0004
SUCCESS = 0x0100

A_MAPPED = 0x0001
A_CHANGE_REQUEST = 0x0003
A_CHANGED = 0x0005
A_USERNAME = 0x0006
A_INTEGRITY = 0x0008
A_ERROR = 0x0009
A_LIFETIME = 0x000D
A_REALM = 0x0014
A_NONCE = 0x0015
A_XOR_RELAYED = 0x0016
A_REQ_TRANSPORT = 0x0019
A_XOR_MAPPED = 0x0020
A_XOR_MAPPED_OLD = 0x8020
A_OTHER = 0x802C

# Servidores STUN que implementam o RFC 5780 (respondem de outro IP/porta a pedido).
RFC5780_SERVERS = [
    ("stun.voipgate.com", 3478),
    ("stun.schlund.de", 3478),
    ("stun.sipgate.net", 3478),
    ("stun.nextcloud.com", 3478),
]

CGNAT = ipaddress.ip_network("100.64.0.0/10")
_TURN_URL = re.compile(r"^(turns?):(\[[^\]]+\]|[^:?]+)(?::(\d+))?(?:\?transport=(udp|tcp))?$", re.I)


# --------------------------------------------------------------------------- #
# Mensagens STUN/TURN (RFC 8489 / RFC 8656)
# --------------------------------------------------------------------------- #


def _attr(kind: int, value: bytes) -> bytes:
    return struct.pack("!HH", kind, len(value)) + value + b"\0" * (-len(value) % 4)


def encode(mtype: int, tid: bytes, attrs: list[tuple[int, bytes]], key: bytes | None = None) -> bytes:
    body = b"".join(_attr(k, v) for k, v in attrs)
    if key is not None:
        # O MESSAGE-INTEGRITY cobre o cabeçalho com o tamanho já contando ele mesmo (24 bytes).
        head = struct.pack("!HHI12s", mtype, len(body) + 24, MAGIC, tid)
        body += _attr(A_INTEGRITY, hmac.new(key, head + body, hashlib.sha1).digest())
    return struct.pack("!HHI12s", mtype, len(body), MAGIC, tid) + body


def decode(data: bytes) -> tuple[int, bytes, dict[int, bytes]] | None:
    if len(data) < 20:
        return None
    mtype, length, magic, tid = struct.unpack("!HHI12s", data[:20])
    if magic != MAGIC or len(data) < 20 + length:
        return None
    attrs: dict[int, bytes] = {}
    pos = 20
    while pos + 4 <= 20 + length:
        kind, size = struct.unpack("!HH", data[pos:pos + 4])
        attrs.setdefault(kind, data[pos + 4:pos + 4 + size])
        pos += 4 + size + (-size % 4)
    return mtype, tid, attrs


def address(value: bytes | None, tid: bytes, xor: bool) -> tuple[str, int] | None:
    if not value or len(value) < 8:
        return None
    family, port = value[1], struct.unpack("!H", value[2:4])[0]
    raw = value[4:20] if family == 2 else value[4:8]
    if xor:
        port ^= MAGIC >> 16
        mask = struct.pack("!I", MAGIC) + tid
        raw = bytes(b ^ mask[i] for i, b in enumerate(raw))
    try:
        ip = socket.inet_ntop(socket.AF_INET6 if family == 2 else socket.AF_INET, raw)
    except (OSError, ValueError):
        return None
    return ip, port


def mapped_of(attrs: dict[int, bytes], tid: bytes) -> tuple[str, int] | None:
    for kind, xor in ((A_XOR_MAPPED, True), (A_XOR_MAPPED_OLD, True), (A_MAPPED, False)):
        if kind in attrs:
            return address(attrs[kind], tid, xor)
    return None


def error_of(attrs: dict[int, bytes]) -> tuple[int, str]:
    value = attrs.get(A_ERROR, b"")
    if len(value) < 4:
        return 0, ""
    return (value[2] & 0x7) * 100 + value[3], value[4:].decode(errors="replace")


# --------------------------------------------------------------------------- #
# Transporte
# --------------------------------------------------------------------------- #


def udp_ask(sock: socket.socket, dest, msg: bytes, tid: bytes, timeout=1.2, tries=3):
    """Envia e espera a resposta com o mesmo id. Devolve (atributos, tipo, origem) ou None."""
    sock.settimeout(timeout)
    for _ in range(tries):
        sock.sendto(msg, dest)
        deadline = time.monotonic() + timeout
        while (left := deadline - time.monotonic()) > 0:
            sock.settimeout(left)
            try:
                data, src = sock.recvfrom(4096)
            except (socket.timeout, ConnectionResetError):
                break
            parsed = decode(data)
            if parsed and parsed[1] == tid:
                return parsed[2], parsed[0], src
    return None


class Stream:
    """STUN sobre TCP ou TLS: as mensagens vão em sequência, sem enquadramento extra."""

    def __init__(self, host: str, port: int, tls: bool, timeout=5.0):
        raw = socket.create_connection((host, port), timeout=timeout)
        self.sock = ssl.create_default_context().wrap_socket(raw, server_hostname=host) if tls else raw
        self.sock.settimeout(timeout)

    def _read(self, n: int) -> bytes:
        buf = b""
        while len(buf) < n:
            chunk = self.sock.recv(n - len(buf))
            if not chunk:
                raise ConnectionError("conexão fechada pelo servidor")
            buf += chunk
        return buf

    def ask(self, msg: bytes, tid: bytes):
        self.sock.sendall(msg)
        while True:
            head = self._read(20)
            body = self._read(struct.unpack("!H", head[2:4])[0])
            parsed = decode(head + body)
            if parsed and parsed[1] == tid:
                return parsed[2], parsed[0], None

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass


def resolve(host: str, port: int, family=socket.AF_INET) -> tuple[str, int] | None:
    try:
        info = socket.getaddrinfo(host.strip("[]"), port, family, socket.SOCK_DGRAM)
    except OSError:
        return None
    return info[0][4][:2] if info else None


def stun_hosts(public_ice: list) -> list[tuple[str, int]]:
    out = []
    for entry in public_ice:
        for url in as_list(entry.get("urls")):
            m = re.match(r"^stuns?:(\[[^\]]+\]|[^:?]+)(?::(\d+))?", url)
            if m:
                out.append((m.group(1), int(m.group(2) or 3478)))
    return out


# --------------------------------------------------------------------------- #
# Testes
# --------------------------------------------------------------------------- #


def check_cgnat() -> dict:
    """Primeiros saltos da rota (tracert/traceroute): 100.64/10 = CGNAT da operadora."""
    if sys.platform == "win32":
        cmd = ["tracert", "-d", "-h", "4", "-w", "700", "1.1.1.1"]
    else:
        cmd = ["traceroute", "-n", "-m", "4", "-w", "1", "1.1.1.1"]
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=40, errors="replace").stdout
    except (OSError, subprocess.SubprocessError):
        return {"hops": None}
    hops = []
    for line in out.splitlines():
        m = re.match(r"^\s*(\d+)\s.*?(\d{1,3}(?:\.\d{1,3}){3})\s*$", line)
        if m and m.group(2) != "1.1.1.1":
            hops.append(m.group(2))
    cgnat = next((h for h in hops if ipaddress.ip_address(h) in CGNAT), None)
    double = next((h for h in hops[1:] if ipaddress.ip_address(h).is_private), None)
    return {"hops": hops, "cgnat": cgnat, "double": double}


def check_ipv6() -> dict:
    target = resolve("stun.l.google.com", 19302, socket.AF_INET6)
    if not target:
        return {"ok": False}
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as sock:
            tid = os.urandom(12)
            got = udp_ask(sock, target, encode(BINDING, tid, []), tid, timeout=1.0, tries=2)
    except OSError:
        return {"ok": False}
    mapped = got and mapped_of(got[0], tid)
    return {"ok": bool(mapped), "addr": mapped[0] if mapped else None}


def check_nat(public_ice: list) -> dict:
    """Mapeamento (mesma porta para destinos diferentes?) e filtragem (RFC 5780)."""
    result: dict = {"filtering": None, "server": None}
    # Cada socket local gera um conjunto de endereços externos; só se compara dentro do mesmo socket.
    per_socket: list[set] = []
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("0.0.0.0", 0))
        seen, endpoints = set(), set()
        for host, port in stun_hosts(public_ice):
            dest = resolve(host, port)
            if not dest or dest in seen:
                continue
            seen.add(dest)
            tid = os.urandom(12)
            got = udp_ask(sock, dest, encode(BINDING, tid, []), tid)
            if got and (m := mapped_of(got[0], tid)):
                endpoints.add(m)
        if endpoints:
            per_socket.append(endpoints)

    blocked_votes = 0
    for host, port in RFC5780_SERVERS:
        dest = resolve(host, port)
        if not dest:
            continue
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.bind(("0.0.0.0", 0))
            tid = os.urandom(12)
            got = udp_ask(sock, dest, encode(BINDING, tid, []), tid)
            if not got:
                continue
            other = address(got[0].get(A_OTHER) or got[0].get(A_CHANGED), tid, False)
            if not other or other[0] == dest[0]:
                continue  # sem suporte a responder de outro IP
            first = mapped_of(got[0], tid)
            tid2 = os.urandom(12)
            alt = udp_ask(sock, (other[0], dest[1]), encode(BINDING, tid2, []), tid2)
            if alt and first and (m2 := mapped_of(alt[0], tid2)):
                per_socket.append({first, m2})
            # CHANGE-REQUEST: 0x06 = responda de outro IP e outra porta; 0x02 = só outra porta.
            tid3 = os.urandom(12)
            any_ok = udp_ask(sock, dest, encode(BINDING, tid3, [(A_CHANGE_REQUEST, struct.pack("!I", 0x06))]), tid3, timeout=1.0, tries=2)
            tid4 = os.urandom(12)
            port_ok = udp_ask(sock, dest, encode(BINDING, tid4, [(A_CHANGE_REQUEST, struct.pack("!I", 0x02))]), tid4, timeout=1.0, tries=2)
        result["server"] = host
        if any_ok:
            result["filtering"] = "independent"
            break
        if port_ok:
            result["filtering"] = "address"
            break
        blocked_votes += 1
        if blocked_votes >= 2:  # dois servidores diferentes concordando bastam
            result["filtering"] = "address-port"
            break
    if result["filtering"] is None and blocked_votes:
        result["filtering"] = "address-port"

    result["public_ip"] = next(iter(per_socket[0]))[0] if per_socket else None
    if not per_socket:
        result["mapping"] = None
    elif all(len(group) == 1 for group in per_socket):
        result["mapping"] = "independent"
    else:
        result["mapping"] = "dependent"
    return result


def parse_turn_url(url: str) -> tuple[str, str, int, str] | None:
    m = _TURN_URL.match(url.strip())
    if not m:
        return None
    scheme, host, port, transport = m.group(1).lower(), m.group(2), m.group(3), (m.group(4) or "").lower()
    tls = scheme == "turns"
    transport = "tls" if tls else (transport or "udp")
    return scheme, host, int(port or (5349 if tls else 3478)), transport


def turn_allocate(url: str, username: str, password: str) -> dict:
    """Alocação TURN completa (com autenticação) e liberação logo em seguida."""
    parsed = parse_turn_url(url)
    if not parsed:
        return {"ok": False, "error": "URL inválida"}
    _, host, port, transport = parsed
    started = time.monotonic()
    conn = sock = None
    try:
        if transport == "udp":
            dest = resolve(host, port)
            if not dest:
                return {"ok": False, "error": "nome não resolvido (DNS)"}
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

            def ask(msg, tid):
                return udp_ask(sock, dest, msg, tid, timeout=1.5, tries=3)
        else:
            conn = Stream(host, port, tls=transport == "tls")
            ask = conn.ask

        udp = struct.pack("!I", 17 << 24)  # REQUESTED-TRANSPORT = UDP (o que o navegador usa)
        tid = os.urandom(12)
        got = ask(encode(ALLOCATE, tid, [(A_REQ_TRANSPORT, udp)]), tid)
        if not got:
            return {"ok": False, "error": "sem resposta (porta bloqueada ou servidor fora do ar)"}
        attrs, mtype, _ = got
        key = auth = None
        # 1ª resposta: 401 com REALM/NONCE. Depois, 438 (nonce vencido) pede só mais uma volta.
        for _ in range(2):
            if mtype == ALLOCATE | SUCCESS:
                break
            code, _reason = error_of(attrs)
            if code not in (401, 438) or A_NONCE not in attrs or (key is not None and code == 401):
                break
            realm = attrs.get(A_REALM, b"")
            key = hashlib.md5(f"{username}:{realm.decode(errors='replace')}:{password}".encode()).digest()
            auth = [(A_USERNAME, username.encode()), (A_REALM, realm), (A_NONCE, attrs[A_NONCE])]
            tid = os.urandom(12)
            got = ask(encode(ALLOCATE, tid, [*auth, (A_REQ_TRANSPORT, udp)], key), tid)
            if not got:
                return {"ok": False, "error": "sem resposta à autenticação"}
            attrs, mtype, _ = got
        if mtype != ALLOCATE | SUCCESS:
            code, reason = error_of(attrs)
            # A Cloudflare responde 400 para usuário que ela não emitiu; coturn usa 401/441.
            if code in (400, 401, 441) and key is not None:
                return {"ok": False, "error": f"credenciais recusadas (erro {code})"}
            return {"ok": False, "error": f"erro {code} {reason}".strip()}
        rtt = (time.monotonic() - started) * 1000
        relayed = address(attrs.get(A_XOR_RELAYED), tid, True)
        mapped = mapped_of(attrs, tid)
        if auth:  # libera a alocação (LIFETIME = 0); a resposta não importa
            tid_r = os.urandom(12)
            msg = encode(REFRESH, tid_r, [*auth, (A_LIFETIME, b"\0\0\0\0")], key)
            try:
                sock.sendto(msg, dest) if transport == "udp" else conn.sock.sendall(msg)
            except OSError:
                pass
        return {"ok": True, "relayed": relayed, "mapped": mapped, "ms": rtt}
    except (socket.timeout, TimeoutError):
        return {"ok": False, "error": "tempo esgotado (porta bloqueada?)"}
    except ssl.SSLError as exc:
        return {"ok": False, "error": f"falha no TLS ({exc.reason or exc})"}
    except OSError as exc:
        return {"ok": False, "error": f"sem conexão ({exc.strerror or exc})"}
    finally:
        if sock:
            sock.close()
        if conn:
            conn.close()


async def check_turn(turn: TurnService) -> dict:
    if not turn.enabled:
        return {"enabled": False}
    servers = await turn.ice_servers("diagnostico")
    jobs = []
    seen = set()
    for entry in servers:
        for url in as_list(entry.get("urls")):
            if is_turn_url(url) and url not in seen:
                seen.add(url)
                jobs.append((url, entry.get("username", ""), entry.get("credential", "")))
    results = await asyncio.gather(*(asyncio.to_thread(turn_allocate, *job) for job in jobs))
    return {"enabled": True, "label": turn.label, "error": turn.last_error, "tests": list(zip((j[0] for j in jobs), results))}


# --------------------------------------------------------------------------- #
# Relatório
# --------------------------------------------------------------------------- #

OK, BAD, WARN = "✓", "✗", "!"


def report(cgnat: dict, ipv6: dict, nat: dict, turn: dict) -> int:
    print("\n  Diagnóstico de rede do JoBi Share")
    print("  ─────────────────────────────────")

    print("\n  Saída para a internet")
    if cgnat.get("hops") is None:
        print(f"    {WARN} não foi possível rastrear a rota (tracert/traceroute indisponível)")
    else:
        print(f"    primeiros saltos: {' → '.join(cgnat['hops']) or '(sem resposta)'}")
        if cgnat.get("cgnat"):
            print(f"    {WARN} CGNAT da operadora ({cgnat['cgnat']}): seu IP público é dividido com outros clientes")
        elif cgnat.get("double"):
            print(f"    {WARN} NAT duplo (dois roteadores em sequência, {cgnat['double']})")
        else:
            print(f"    {OK} sem CGNAT aparente")
    if nat.get("public_ip"):
        print(f"    IP público visto de fora: {nat['public_ip']}")
    print(f"    {OK + ' IPv6 público: ' + ipv6['addr'] if ipv6.get('ok') else BAD + ' sem IPv6'}")

    print("\n  Comportamento do NAT (UDP)")
    mapping, filtering = nat.get("mapping"), nat.get("filtering")
    if mapping is None:
        print(f"    {BAD} nenhum servidor STUN respondeu: UDP pode estar bloqueado nesta rede")
    elif mapping == "independent":
        print(f"    {OK} mapeamento estável: a mesma porta externa para qualquer destino")
    else:
        print(f"    {BAD} mapeamento muda conforme o destino (NAT simétrico)")
    labels = {
        "independent": (OK, "filtragem aberta: aceita pacotes de qualquer origem (full cone)"),
        "address": (OK, "filtragem por endereço: aceita quem você já contatou, de qualquer porta"),
        "address-port": (WARN, "filtragem por endereço e porta: só aceita quem você contatou naquela porta"),
    }
    if filtering in labels:
        sym, text = labels[filtering]
        print(f"    {sym} {text}")
    elif mapping is not None:
        print(f"    {WARN} filtragem não medida (nenhum servidor RFC 5780 respondeu)")

    print("\n  Servidor TURN (reserva)")
    turn_ok = False
    if not turn.get("enabled"):
        print(f"    {WARN} não configurado")
    else:
        print(f"    provedor: {turn['label']}")
        if not turn["tests"]:
            print(f"    {BAD} sem credenciais: {turn.get('error') or 'nenhum endereço TURN'}")
        for url, res in turn["tests"]:
            if res["ok"]:
                turn_ok = True
                relay = f"{res['relayed'][0]}:{res['relayed'][1]}" if res.get("relayed") else "?"
                print(f"    {OK} {url}  →  relay {relay}  ({res['ms']:.0f} ms)")
            else:
                print(f"    {BAD} {url}  →  {res['error']}")

    print("\n  Conclusão")
    if mapping == "independent" and filtering in ("independent", "address"):
        direct = "A rota direta deve funcionar com quase todo mundo."
    elif mapping == "independent":
        direct = ("A rota direta funciona com redes parecidas com a sua, mas falha com quem está atrás de "
                  "NAT simétrico (comum em 4G/5G e redes corporativas).")
    elif mapping is None:
        direct = "Sem UDP, só o TURN por TCP/TLS (portas 443/80) consegue conectar."
    else:
        direct = "Com NAT simétrico, a rota direta quase nunca funciona; o TURN é necessário."
    print(f"    • {direct}")
    if ipv6.get("ok"):
        print("    • Com quem também tiver IPv6, a conexão direta deve funcionar sem depender do NAT.")
    if turn_ok:
        print("    • TURN funcionando: quando a rota direta falhar, o vídeo passa por ele (cifrado).")
    elif turn.get("enabled"):
        print("    • O TURN está configurado mas não respondeu: confira as credenciais no config.json.")
    elif not (mapping == "independent" and filtering in ("independent", "address")):
        print("    • Recomendado: configurar um TURN (veja \"TURN\" no README) para os casos sem rota direta.")
    print()
    return 1 if turn.get("enabled") and not turn_ok else 0


async def run(public_ice: list, turn: TurnService) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass
    print("\n  Testando a rede (leva até ~30 s)…")
    try:
        cgnat, ipv6, nat, turn_res = await asyncio.gather(
            asyncio.to_thread(check_cgnat),
            asyncio.to_thread(check_ipv6),
            asyncio.to_thread(check_nat, public_ice),
            check_turn(turn),
        )
    finally:
        await turn.close()
    return report(cgnat, ipv6, nat, turn_res)
