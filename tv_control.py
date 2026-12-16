#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
tv_control.py - identificacao rica de aparelho (mDNS/TXT) e controle de
TVs/Cast na LAN: Roku ECP (porta 8060, sem autenticacao) e protocolo DIAL
(Chromecast e varias Smart TVs - LG, Android TV, algumas Samsung/Vizio/Sony).

Importado pelo venicut.py (Engine.tv_detectar/tv_tecla/tv_abrir_app/
tv_youtube e Engine._finger). Nao roda sozinho.
"""
import re
import socket
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET

from scapy.all import DNS, DNSQR, Ether, IP, UDP, sr1, srp1

SERVICOS_MDNS = (
    "_device-info._tcp.local",
    "_googlecast._tcp.local",
    "_airplay._tcp.local",
    "_raop._tcp.local",
    "_homekit._tcp.local",
    "_spotify-connect._tcp.local",
    "_amzn-wplay._tcp.local",
)

TECLAS_ROKU = ("Home", "Back", "Select", "Up", "Down", "Left", "Right",
               "Play", "Rev", "Fwd", "InstantReplay", "Info", "VolumeUp",
               "VolumeDown", "VolumeMute", "PowerOff", "PowerOn",
               "ChannelUp", "ChannelDown", "FindRemote")


def _de_prefixo(item):
    # cada "character-string" do TXT (RFC 1035) carrega 1 byte de tamanho
    # colado na frente. Quando o scapy devolve rdata ja em lista, cada
    # pedaco as vezes AINDA vem com esse byte de tamanho grudado (checado
    # na pratica contra um DNSRR TXT de verdade); so tira o byte quando ele
    # bate exatamente com o tamanho do resto, pra nao arriscar comer um
    # caractere de uma string ja limpa.
    if isinstance(item, (bytes, bytearray)) and len(item) >= 1 and item[0] == len(item) - 1:
        return bytes(item[1:])
    return bytes(item) if isinstance(item, (bytes, bytearray)) else item


def _parse_txt(rdata):
    # TXT do mDNS e uma sequencia de strings "chave=valor" - em versoes
    # novas do scapy isso ja vem separado em lista, em outras vem como um
    # blob com prefixo de tamanho em cada string; trata os dois jeitos.
    pares = {}
    if isinstance(rdata, (list, tuple)):
        itens = [_de_prefixo(x) for x in rdata]
    elif isinstance(rdata, (bytes, bytearray)):
        itens, i = [], 0
        rdata = bytes(rdata)
        while i < len(rdata):
            n = rdata[i]
            i += 1
            itens.append(rdata[i:i + n])
            i += n
    else:
        itens = [rdata]
    for item in itens:
        if isinstance(item, (bytes, bytearray)):
            item = item.decode("utf-8", "ignore")
        if not isinstance(item, str) or "=" not in item:
            continue
        k, v = item.split("=", 1)
        pares[k.strip().lower()] = v.strip()
    return pares


def mdns_info(ip, mac=None, timeout=1.2):
    """Pergunta direto pro IP (unicast - mesmo truque que o mdns_nome() do
    venicut.py ja usa pra achar hostname) pelos servicos mDNS mais comuns
    de celular/TV/cast numa unica consulta DNS com varios qd, e devolve
    {"modelo":..., "nome":..., "servicos":[...]}, tudo vazio se nada
    respondeu. iPhone/iPad/Mac/AppleTV respondem com "model=" (ex.
    iPhone14,3); Chromecast/Android TV/Google Home respondem com "md="
    (nome de modelo ja legivel); AirPlay com "am=".
    """
    out = {"modelo": "", "nome": "", "servicos": []}
    try:
        consulta = (UDP(sport=5353, dport=5353) /
                    DNS(id=0, qd=[DNSQR(qname=s, qtype="PTR") for s in SERVICOS_MDNS]))
        if mac:
            r = srp1(Ether(dst=mac) / IP(dst=ip) / consulta, timeout=timeout, verbose=0)
        else:
            r = sr1(IP(dst=ip) / consulta, timeout=timeout, verbose=0)
        if not r or DNS not in r:
            return out
        d = r[DNS]
        regs = []
        for secao, n in ((getattr(d, "an", None), d.ancount),
                         (getattr(d, "ar", None), d.arcount)):
            if secao is None:
                continue
            try:
                for i in range(int(n or 0)):
                    regs.append(secao[i])
            except Exception:
                continue
        for rr in regs:
            try:
                nome_rr = (rr.rrname.decode("utf-8", "ignore")
                          if isinstance(rr.rrname, bytes) else str(rr.rrname)).rstrip(".")
            except Exception:
                nome_rr = ""
            for s in SERVICOS_MDNS:
                if s.rstrip(".") in nome_rr and s not in out["servicos"]:
                    out["servicos"].append(s)
            if getattr(rr, "type", 0) != 16:
                continue
            pares = _parse_txt(rr.rdata)
            modelo = pares.get("md") or pares.get("model") or pares.get("am")
            if modelo and not out["modelo"]:
                out["modelo"] = modelo[:60]
            fn = pares.get("fn") or pares.get("n")
            if fn and not out["nome"]:
                out["nome"] = fn[:60]
    except Exception:
        pass
    return out


def roku_info(ip, timeout=2.0):
    """http://ip:8060/query/device-info - API ECP do Roku, sem login.
    Devolve {} se o aparelho nao for Roku ou nao respondeu."""
    try:
        with urllib.request.urlopen(f"http://{ip}:8060/query/device-info",
                                    timeout=timeout) as r:
            xml = r.read(8000).decode("utf-8", "ignore")
        raiz = ET.fromstring(xml)

        def pega(tag):
            el = raiz.find(tag)
            return el.text.strip() if el is not None and el.text else ""

        return {
            "modelo": pega("model-name") or pega("friendly-model-name"),
            "nome": pega("friendly-device-name") or pega("user-device-name"),
            "serial": pega("serial-number"),
            "versao": pega("software-version"),
        }
    except Exception:
        return {}


def roku_apps(ip, timeout=2.0):
    """http://ip:8060/query/apps - lista de apps instalados (id, nome)."""
    try:
        with urllib.request.urlopen(f"http://{ip}:8060/query/apps",
                                    timeout=timeout) as r:
            xml = r.read(20000).decode("utf-8", "ignore")
        raiz = ET.fromstring(xml)
        return [(el.get("id", ""), (el.text or "").strip())
                for el in raiz.findall("app")]
    except Exception:
        return []


def roku_tecla(ip, tecla, timeout=2.0):
    """POST /keypress/<tecla> - aperta uma tecla do controle remoto.
    Devolve (ok, motivo) - motivo preenchido so quando ok=False, com o
    HTTP/erro de verdade (antes um bare except engolia tudo e so dava
    pra saber que "falhou", sem nenhuma pista de por que)."""
    if tecla not in TECLAS_ROKU:
        return False, f"tecla {tecla!r} invalida"
    try:
        req = urllib.request.Request(f"http://{ip}:8060/keypress/{tecla}",
                                     method="POST")
        with urllib.request.urlopen(req, timeout=timeout):
            pass
        return True, ""
    except urllib.error.HTTPError as e:
        return False, f"HTTP {e.code}"
    except Exception as e:
        return False, str(e) or type(e).__name__


def roku_abrir_app(ip, app_id, timeout=3.0):
    """POST /launch/<id> - abre um app Roku pelo id (ex: 837 = YouTube).
    Devolve (ok, motivo) - ver roku_tecla."""
    try:
        req = urllib.request.Request(f"http://{ip}:8060/launch/{app_id}",
                                     method="POST")
        with urllib.request.urlopen(req, timeout=timeout):
            pass
        return True, ""
    except urllib.error.HTTPError as e:
        return False, f"HTTP {e.code}"
    except Exception as e:
        return False, str(e) or type(e).__name__


def _dial_parse(xml, apps_url, ip, porta_padrao=8008):
    raiz = ET.fromstring(xml)
    ns = {"d": "urn:schemas-upnp-org:device-1-0"}
    fn = raiz.findtext(".//d:friendlyName", default="", namespaces=ns) or ""
    md = raiz.findtext(".//d:modelName", default="", namespaces=ns) or ""
    if not fn and not md:
        return {}
    if not apps_url:
        # Convencao padrao do DIAL quando nao veio o cabecalho
        # Application-URL (o GET direto em /ssdp/device-desc.xml, usado
        # no fallback abaixo, nao passa por SSDP - nao tem esse
        # cabecalho pra copiar). E o caminho que toda lib de Chromecast
        # usa na pratica quando so tem o IP.
        apps_url = f"http://{ip}:{porta_padrao}/apps"
    return {"nome": fn.strip()[:60], "modelo": md.strip()[:60],
            "apps_url": apps_url.rstrip("/") + "/"}


def _dial_via_ssdp(ip, timeout):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(timeout)
        msg = (b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n"
               b'MAN: "ssdp:discover"\r\nMX: 1\r\n'
               b"ST: urn:dial-multiscreen-org:service:dial:1\r\n\r\n")
        s.sendto(msg, (ip, 1900))
        dados, _ = s.recvfrom(4096)
        s.close()
        m = re.search(rb"LOCATION:\s*(\S+)", dados, re.I)
        if not m:
            return {}
        local = m.group(1).decode().strip()
        req = urllib.request.Request(local)
        with urllib.request.urlopen(req, timeout=timeout) as r:
            apps_url = r.headers.get("Application-URL", "")
            xml = r.read(20000).decode("utf-8", "ignore")
        return _dial_parse(xml, apps_url, ip)
    except Exception:
        return {}


def _dial_via_multicast(ip, timeout):
    """M-SEARCH mandado de verdade pro ENDERECO multicast 239.255.255.250
    (_dial_via_ssdp manda o mesmo texto mas pelo socket.sendto(msg,
    (ip, 1900)) - ou seja, unicast direto pro IP do aparelho, so com o
    cabecalho HOST dizendo multicast por dentro). Tem aparelho DIAL cujo
    socket SSDP so esta de fato inscrito (IGMP) no grupo multicast - um
    datagrama unicast endereçado a ele nunca bate nesse socket, mesmo a
    porta 1900 estando "aberta" (e por isso a porta aparecia aberta no
    scan mas a descoberta nunca respondia). Aqui manda pro grupo de
    verdade e fica ouvindo QUALQUER resposta no mesmo socket (chegam de
    volta como unicast normal pro nosso IP:porta de origem - nao precisa
    entrar no grupo multicast pra receber a resposta, so pra mandar nao
    precisa nem isso), filtrando pela que veio do IP que a gente quer."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.settimeout(timeout)
        msg = (b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n"
               b'MAN: "ssdp:discover"\r\nMX: 2\r\n'
               b"ST: urn:dial-multiscreen-org:service:dial:1\r\n\r\n")
        s.sendto(msg, ("239.255.255.250", 1900))
        fim = time.time() + timeout
        local = None
        while time.time() < fim:
            restante = fim - time.time()
            if restante <= 0:
                break
            s.settimeout(restante)
            try:
                dados, (de_ip, _) = s.recvfrom(4096)
            except socket.timeout:
                break
            if de_ip != ip:
                continue
            m = re.search(rb"LOCATION:\s*(\S+)", dados, re.I)
            if m:
                local = m.group(1).decode().strip()
                break
        s.close()
        if not local:
            return {}
        req = urllib.request.Request(local)
        with urllib.request.urlopen(req, timeout=timeout) as r:
            apps_url = r.headers.get("Application-URL", "")
            xml = r.read(20000).decode("utf-8", "ignore")
        return _dial_parse(xml, apps_url, ip)
    except Exception:
        return {}


def _dial_via_http(ip, porta, timeout):
    try:
        req = urllib.request.Request(f"http://{ip}:{porta}/ssdp/device-desc.xml")
        with urllib.request.urlopen(req, timeout=timeout) as r:
            apps_url = r.headers.get("Application-URL", "")
            xml = r.read(20000).decode("utf-8", "ignore")
        return _dial_parse(xml, apps_url, ip, porta_padrao=porta)
    except Exception:
        return {}


def dial_descobrir(ip, timeout=2.5):
    """Protocolo DIAL (SSDP + REST, usado por Chromecast e varias Smart TVs
    - LG, muita Android TV, algumas Samsung/Vizio/Sony): descobre a URL de
    apps, de dois jeitos. Devolve {"nome":..., "modelo":..., "apps_url":...}
    ou {} se o aparelho nao suportar DIAL.

    1) SSDP unicast direto pro IP (como era antes) - quando responde, traz
       o Application-URL certinho no cabecalho da propria resposta.
    2) SSDP multicast de verdade pro grupo 239.255.255.250 (novo) - pega
       o aparelho cujo socket SSDP so esta inscrito no grupo multicast e
       nunca responde a (1). Tambem traz o Application-URL certo.
    3) Fallback por ultimo: GET direto em /ssdp/device-desc.xml nas portas
       8008/8009, CHUTANDO a apps_url como http://ip:porta/apps (convencao
       Chromecast) porque esse GET simples nao tem o cabecalho
       Application-URL pra copiar. So usado quando nem (1) nem (2)
       respondem - o aparelho pode ate aparecer (nome/modelo), mas o
       controle (tv_youtube/tv_abrir_app) so funciona de verdade se o
       chute acertar o caminho real que o firmware usa.
    """
    info = _dial_via_ssdp(ip, timeout)
    if info:
        return info
    info = _dial_via_multicast(ip, timeout)
    if info:
        return info
    for porta in (8008, 8009):
        info = _dial_via_http(ip, porta, timeout)
        if info:
            return info
    return {}


def dial_lancar_youtube(apps_url, video_id="", timeout=3.0):
    """POST pra <apps_url>YouTube - abre o app YouTube na TV (video_id
    opcional ja toca o video direto). YouTube e o app DIAL mais
    padronizado, funciona na maioria das Smart TVs/Chromecast de
    verdade - MAS varios aparelhos so implementam a parte de
    descoberta/anuncio UPnP (respondem SSDP/servem o XML com
    friendlyName) sem implementar a API REST de controle (POST
    /apps/<nome>) de verdade: "aparece" como DIAL mas nao se deixa
    controlar. Devolve (ok, motivo) - motivo preenchido so quando
    ok=False, com o HTTP/erro de verdade, pra dar pra diferenciar
    "aparelho nao suporta mesmo" (404/Connection refused) de "URL de
    apps errada" (quando o Application-URL teve que ser chutado, ver
    _dial_parse) ou timeout de rede."""
    if not apps_url:
        return False, "sem apps_url (Detectar nao achou URL de controle)"
    try:
        corpo = f"v={video_id}".encode() if video_id else b""
        req = urllib.request.Request(apps_url + "YouTube",
                                     data=corpo or None, method="POST")
        with urllib.request.urlopen(req, timeout=timeout):
            pass
        return True, ""
    except urllib.error.HTTPError as e:
        return False, f"HTTP {e.code} em {apps_url}YouTube"
    except Exception as e:
        return False, f"{e or type(e).__name__} em {apps_url}YouTube"
