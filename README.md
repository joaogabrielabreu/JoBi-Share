# JoBi compartilhamento de tela P2P

Compartilhe a tela do PC em tempo real com qualquer pessoa, no celular ou no PC.
Basta ter um navegador, sem instalar nada do lado de quem assiste.

- **Qualidade ajustável ao vivo:** 720p / 1080p / 1440p / Nativa × 15 / 30 / 60 fps,
  modo *Movimento* (jogos e vídeos) ou *Nitidez* (texto e código), e codec
  (AV1 / VP9 / H.264 / VP8).
- **Direto entre os dispositivos (P2P):** o vídeo não passa pelo servidor.
  Quando as redes não permitem (CGNAT, 4G/5G, firewall), ele passa por um
  servidor **TURN** de reserva, ainda cifrado de ponta a ponta.
- **Integridade garantida:** criptografia de ponta a ponta, autenticação de
  cada pacote e verificação por código contra interceptação (detalhes abaixo).
- Áudio do sistema, troca de tela sem desconectar, pausa, vários espectadores
  (até 8), QR code para o celular, tela cheia e picture-in-picture.

## Como usar

1. Dê dois cliques em **`Iniciar.bat`**. Na primeira vez, ele cria o ambiente
   Python e baixa as dependências (e o `cloudflared`, usado no link de internet).
2. O navegador abre em `http://localhost:8420`. Clique em **Começar a transmitir**,
   ajuste a qualidade e clique em **Escolher tela**.
3. Envie o **link** (aba *Internet* para quem está longe, *Mesma rede* para quem
   está no mesmo Wi-Fi) ou o **código** (ex.: `K7M-2QX`). No celular, dá para
   usar o **QR code**.
4. Aceite o pedido de entrada. Os dois lados veem um **código de segurança de
   6 dígitos**. Confirmem por ligação ou mensagem que é o mesmo número e cliquem
   em **Confere**. A tela só é liberada depois disso (dá para desativar).

`Iniciar (somente rede local).bat` não cria link público: só aparelhos na mesma
rede conseguem entrar.

Requisitos: Python 3.10+ no PC que transmite. Para transmitir, use Chrome, Edge
ou Firefox no computador. Para assistir, qualquer navegador moderno serve
(Chrome, Safari, Firefox, Edge, inclusive no celular).

## Como a integridade é garantida

| Camada | O que garante |
|---|---|
| **DTLS-SRTP** (WebRTC) | Vídeo, áudio e controle cifrados (AES) de ponta a ponta. O servidor só faz a apresentação e nunca vê o conteúdo. |
| **Autenticação por pacote** (HMAC-SHA1 / AES-GCM) | Um pacote alterado no caminho é descartado. O que é exibido é exatamente o que foi enviado. Perdas de rede são repostas por retransmissão (NACK) e aparecem nas estatísticas. |
| **Compromisso + código de verificação (SAS)** | O anfitrião gera uma chave DTLS nova para cada espectador e envia o *hash* dela antes de ver a chave do espectador. O espectador confere esse compromisso quando a resposta chega, e os dois calculam um código de 6 dígitos a partir das duas chaves realmente usadas. Um intermediário, mesmo o próprio servidor, teria códigos diferentes nos dois lados, e o compromisso impede que ele "fabrique" um código igual (1 chance em 1.000.000 por tentativa). |
| **Liberação só após verificar** | Com a opção ativada (padrão), nenhuma imagem sai do PC antes de o anfitrião confirmar o código. As confirmações viajam pelo canal de dados cifrado, então não podem ser forjadas pelo servidor. |
| **Validação do SDP** | Descrições de sessão com impressões digitais divergentes ou fora do padrão são rejeitadas, e a chave não pode mudar no meio da sessão. |
| **TURN só repassa** | Quando o vídeo passa pelo TURN, ele já saiu cifrado do navegador. O TURN não tem as chaves, então não vê nem altera a imagem, e o código de segurança detectaria qualquer troca de chave. |

No espectador, o botão de estatísticas mostra a versão do DTLS, a cifra SRTP,
os pacotes recebidos e perdidos, as retransmissões, os congelamentos e a
impressão digital da chave do anfitrião.

## Rede e conectividade

```
   Quem transmite (este PC)                                   Quem assiste
 ┌───────────────────────────┐   página + sinalização     ┌───────────────┐
 │ navegador ◄──► server.py  │◄──── Cloudflare Tunnel ───►│   navegador   │
 └──────────┬────────────────┘     (https / wss)          └───────┬───────┘
            │                                                     │
            │  1. rota direta P2P (DTLS-SRTP), descoberta via STUN │
            ├─────────────────────────────────────────────────────┤
            │  2. sem rota direta: repasse cifrado pelo TURN       │
            └──────────────────►  servidor TURN  ◄─────────────────┘
```

- **Túnel:** o link de internet usa um **Cloudflare Quick Tunnel** (gratuito,
  sem conta, HTTPS). Ele só transporta a página e a sinalização, nunca o vídeo.
  O link só aparece depois que o túnel conecta de verdade.
- **Rota direta (P2P):** cada navegador descobre o próprio endereço público
  pelo STUN (Google/Cloudflare) e os dois tentam se alcançar diretamente.
- **TURN (reserva):** se as redes não deixam, por exemplo com CGNAT da
  operadora de um lado e NAT simétrico de rede móvel do outro, o navegador usa
  o TURN automaticamente. Não há troca manual: a rota direta é sempre
  preferida, e o TURN só entra quando ela falha. A rota em uso aparece nas
  estatísticas do espectador e no cartão de cada espectador
  (`Direta (P2P)` ou `Relay (TURN)`).

### Diagnóstico de rede

Dê dois cliques em **`Diagnostico de rede.bat`** (ou rode `server.py --check`).
Ele mostra:

- se a sua operadora usa CGNAT e se há IPv6;
- como o seu NAT se comporta (mapeamento e filtragem), o que decide com quem a
  rota direta funciona;
- se o TURN configurado responde. Ele faz uma alocação real em cada endereço
  (UDP, TCP e TLS) e diz quais portas a sua rede bloqueia.

### Configurar o TURN

Sem TURN, quem está em redes restritivas pode não conseguir assistir: a tela do
espectador mostra **"Sem rota até o anfitrião"** e explica o motivo. Para
configurar, copie `config.example.json` para `config.json` (fica ao lado do
`server.py` e não vai para o git) e escolha um provedor:

**Cloudflare Realtime TURN (recomendado, sem servidor próprio)**

1. Crie uma conta gratuita em `https://dash.cloudflare.com/sign-up` (se ainda
   não tiver).
2. No painel, abra *Realtime → TURN Server*
   (`https://dash.cloudflare.com/?to=/:account/calls`) e clique em *Create*.
   Deixe a página aberta: o **API Token** só aparece uma vez.
3. Dê dois cliques em **`Configurar TURN.bat`** e cole o **Turn Token ID** e o
   **API Token** quando ele pedir (o token não aparece na tela). Ele confere as
   credenciais com a Cloudflare, grava o `config.json` e testa a retransmissão.

Se preferir fazer à mão, o `config.json` fica assim:

```json
{
  "turn": { "provider": "cloudflare", "keyId": "…", "apiToken": "…" }
}
```

Também dá para usar as variáveis `JOBI_TURN_KEY_ID` e `JOBI_TURN_API_TOKEN`
em vez do arquivo.

O `server.py` pede credenciais temporárias à API (validade de 24 h, ajustável
com `"ttl"` em segundos) e nunca envia a chave de longo prazo ao navegador.
**Custo:** pela página de preços da Cloudflare, os primeiros 1.000 GB de cada
mês são gratuitos (cota dividida com o SFU deles). Depois disso, a Cloudflare
cobra US$ 0,05 por GB que sai do TURN. Confira os valores atuais. Só as
conexões que realmente passam pelo TURN contam. Por exemplo, 5 Mbps dão cerca
de 2,3 GB por hora; 1.000 GB equivalem a umas 440 horas de um espectador
retransmitido.

**coturn próprio** (precisa de um servidor com IP público, como uma VPS; não
funciona atrás de CGNAT). No `turnserver.conf`, use `use-auth-secret` e
`static-auth-secret=<segredo>`:

```json
{
  "turn": {
    "provider": "coturn",
    "urls": ["turn:seu-servidor:3478", "turns:seu-servidor:5349?transport=tcp"],
    "secret": "<o mesmo static-auth-secret>"
  }
}
```

As credenciais são geradas aqui mesmo (HMAC, padrão "TURN REST API") e
expiram sozinhas.

**Usuário e senha fixos** (qualquer provedor):

```json
{
  "turn": { "provider": "static", "urls": ["turn:servidor:3478"], "username": "…", "credential": "…" }
}
```

Entradas TURN na lista antiga `"iceServers"` continuam aceitas e são tratadas
como `static`. A variável `JOBI_CONFIG` aponta para outro arquivo de
configuração, se você quiser manter mais de um.

### Quem recebe as credenciais TURN

O TURN consome banda paga por você, então as credenciais saem do servidor só
pela sinalização e só nestes casos:

- para **quem transmite neste PC** (ou na rede local), ao aceitar alguém;
- para o **espectador que foi aceito**, junto com a aprovação.

Elas não aparecem em `/api/config`, que é público pelo túnel. Uma sala aberta
por alguém de fora, pelo link público, não recebe TURN.

### Modo só-relay

`server.py --relay` (ou `"forceRelay": true`) faz todo o vídeo passar pelo
TURN. Serve para testar o TURN e para não revelar o seu IP a quem assiste.

## Linha de comando

```
.venv\Scripts\python.exe server.py [--public] [--port 8420] [--bind 0.0.0.0] [--no-browser] [--relay] [--check]
```

| Opção | O que faz |
|---|---|
| `--public` | cria o link de internet (Cloudflare Tunnel) |
| `--relay` | força todo o vídeo pelo TURN |
| `--check` | diagnostica a rede e o TURN, depois sai |

## Estrutura

```
server.py              servidor HTTP + WebSocket (aiohttp): salas, repasse de sinalização, túnel
turn.py                provedores TURN (Cloudflare, coturn, fixo) e credenciais temporárias
netcheck.py            diagnóstico de rede: CGNAT, IPv6, NAT (STUN/RFC 5780) e alocação TURN real
config.example.json    modelo do config.json (TURN, modo só-relay)
Diagnostico de rede.bat  atalho para server.py --check
Configurar TURN.bat    assistente: pede as credenciais da Cloudflare, valida e grava o config.json
scripts/configurar_turn.py  o assistente em si
public/index.html      interface
public/css/app.css     estilos
public/js/app.js       navegação entre telas
public/js/host.js      quem transmite: captura, salas, conexões, qualidade
public/js/viewer.js    quem assiste: conexão, verificação, player, estatísticas
public/js/crypto.js    compromisso, código SAS, validação de impressões digitais, SHA-256
public/js/quality.js   predefinições e aplicação no encoder (sem renegociar)
public/js/stats.js     leitura de estatísticas WebRTC, rota em uso e explicação de falhas de rota
public/js/signaling.js cliente WebSocket com reconexão
```
