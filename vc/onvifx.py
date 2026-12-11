"""ONVIF: identificacao sem auth, GetStreamUri com WS-Security, canais de NVR."""
import base64
import hashlib
import os
import re
import urllib.request
from datetime import datetime, timezone

CABECALHO = '<?xml version="1.0"?>'

CORPO_INFO = """<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope">
<s:Body xmlns:a="http://www.onvif.org/ver10/device/wsdl">
<a:GetDeviceInformation/></s:Body></s:Envelope>"""

CORPO_URI = """<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope">
<s:Header>{seg}</s:Header>
<s:Body xmlns:t="http://www.onvif.org/ver10/media/wsdl">
<t:GetStreamUri><t:StreamSetup>
<t:Stream>RTP-Unicast</t:Stream><t:Transport><t:Protocol>RTSP</t:Protocol>
</t:Transport></t:StreamSetup><t:ProfileToken>{perfil}</t:ProfileToken>
</t:GetStreamUri></s:Body></s:Envelope>"""

CORPO_PERFIS = """<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope">
<s:Header>{seg}</s:Header>
<s:Body xmlns:t="http://www.onvif.org/ver10/media/wsdl">
<t:GetProfiles/></s:Body></s:Envelope>"""


def _seguranca(user, senha):
    nonce = os.urandom(16)
    criado = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    digest = base64.b64encode(
        hashlib.sha1(nonce + criado.encode() + senha.encode()).digest()).decode()
    return (
        '<wsse:Security xmlns:wsse="http://docs.oasis-open.org/wss/2004/01/'
        'oasis-200401-wss-wssecurity-secext-1.0.xsd" '
        'xmlns:wsu="http://docs.oasis-open.org/wss/2004/01/'
        'oasis-200401-wss-wssecurity-utility-1.0.xsd">'
        f'<wsse:UsernameToken><wsse:Username>{user}</wsse:Username>'
        '<wsse:Password Type="http://docs.oasis-open.org/wss/2004/01/'
        'oasis-200401-wss-username-token-profile-1.0#PasswordDigest">'
        f'{digest}</wsse:Password>'
        '<wsse:Nonce EncodingType="http://docs.oasis-open.org/wss/2004/01/'
        'oasis-200401-wss-soap-message-security-1.0#Base64Binary">'
        f'{base64.b64encode(nonce).decode()}</wsse:Nonce>'
        f'<wsu:Created>{criado}</wsu:Created></wsse:UsernameToken>'
        '</wsse:Security>')


def _post(ip, corpo, timeout=4):
    req = urllib.request.Request(f"http://{ip}/onvif/device_service",
                                 data=corpo.encode())
    req.add_header("Content-Type", "application/soap+xml; charset=utf-8")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.read().decode(errors="ignore")
    except Exception as e:
        return f"__erro__ {e}"


def info(ip):
    """GetDeviceInformation. Costuma responder sem autenticacao."""
    txt = _post(ip, CORPO_INFO)
    if txt.startswith("__erro__"):
        return {}
    return {
        "fabricante": (re.search(r"<[^>]*Manufacturer>([^<]+)<", txt) or [None, ""])[1],
        "modelo": (re.search(r"<[^>]*Model>([^<]+)<", txt) or [None, ""])[1],
        "firmware": (re.search(r"<[^>]*FirmwareVersion>([^<]+)<", txt) or [None, ""])[1],
        "serial": (re.search(r"<[^>]*SerialNumber>([^<]+)<", txt) or [None, ""])[1],
    }


def uri(ip, user, senha):
    """GetStreamUri autenticado. Devolve a URL exata do stream."""
    seg = _seguranca(user, senha)
    perfis = _post(ip, CORPO_PERFIS.replace("{seg}", seg))
    if perfis.startswith("__erro__"):
        return ""
    token = re.search(r'token="([^"]+)"', perfis)
    if not token:
        return ""
    txt = _post(ip, CORPO_URI.replace("{seg}", seg).replace("{perfil}", token.group(1)))
    if txt.startswith("__erro__"):
        return ""
    m = re.search(r"<[^>]*Uri>([^<]+)<", txt)
    return m.group(1).strip() if m else ""


def canais(ip, user, senha, maximo=16):
    """Varre canais de NVR pelo snapshot."""
    achados = []
    for n in range(1, maximo + 1):
        url = f"http://{ip}/cgi-bin/snapshot.cgi?channel={n}"
        pedido = urllib.request.Request(url)
        pedido.add_header("Authorization", "Basic " + base64.b64encode(
            f"{user}:{senha}".encode()).decode())
        try:
            with urllib.request.urlopen(pedido, timeout=2) as r:
                if r.status == 200 and len(r.read(64)) > 0:
                    achados.append(n)
        except Exception:
            continue
    return achados