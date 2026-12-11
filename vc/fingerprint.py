import re
import socket
import threading
import urllib.request

from . import config, netinfo

_cache = {}
_lock = threading.Lock()


def vendor(mac):
    chave = mac[:8]
    with _lock:
        if chave in _cache:
            return _cache[chave]
    nome = config.VENDORS.get(mac.replace(":", "").upper()[:6], "")
    if not nome:
        try:
            req = urllib.request.Request(f"https://api.macvendors.com/{mac}",
                                         headers={"User-Agent": "VeniceCut/2"})
            with urllib.request.urlopen(req, timeout=3) as r:
                nome = r.read().decode(errors="ignore").strip()[:40]
        except Exception:
            nome = ""
    with _lock:
        _cache[chave] = nome
    return nome


def modelo(ua):
    for padrao, nome in config.MODELOS:
        if re.search(padrao, ua):
            return nome
    return ""


def netbios(ip):
    out = (netinfo.run(["nbtstat", "-A", ip], timeout=6) if netinfo.IS_WIN
           else netinfo.run(["nmblookup", "-A", ip], timeout=6))
    txt = (out.stdout if out else "") or ""
    for m in re.finditer(r"^\s*(\S{1,15})\s+<00>", txt, re.M):
        nome = m.group(1).strip()
        if nome and nome.upper() not in ("__MSBROWSE__", "WORKGROUP"):
            return nome
    return ""


def reverso(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return ""