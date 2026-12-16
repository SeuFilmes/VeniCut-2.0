#!/usr/bin/env python3
# iot_map.py - mapeia aparelhos na LAN. Sem dependencia externa.
import argparse, base64, concurrent.futures, ipaddress, json, re, socket, subprocess, sys, time

PORTAS = {
    23: "telnet", 80: "http", 443: "https", 554: "rtsp", 1883: "mqtt",
    2323: "telnet-alt", 5000: "http-alt", 6668: "tuya", 8080: "http-alt",
    8082: "web-intelbras", 8800: "v380", 8883: "mqtt-tls", 54321: "miio",
}

OUI = {
    "24:6f:28": "Espressif", "84:f3:eb": "Espressif", "a0:20:a6": "Espressif",
    "5c:cf:7f": "Espressif", "30:ae:a4": "Espressif", "3c:71:bf": "Espressif",
    "58:10:8c": "Intelbras", "18:69:d8": "Tuya", "10:d5:61": "Tuya",
    "d8:1f:12": "Tuya", "68:57:2d": "Tuya", "50:02:91": "Tuya",
    "d0:ea:11": "roteador",
}

def _mac(m):        return m.lower().replace("-", ":")
def _oui(m):        return _mac(m)[:8]

def ler_arp():
    """Le a tabela ARP do sistema (Windows ou Linux)."""
    cmd = ["arp", "-a"] if sys.platform.startswith("win") else ["arp", "-an"]
    try:
        txt = subprocess.run(cmd, capture_output=True, text=True, timeout=15).stdout
    except Exception:
        return []
    achados = []
    for l in txt.splitlines():
        m = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F]{2}[-:][0-9a-fA-F:.-]{14,17})", l)
        if m:
            achados.append((m.group(1), m.group(2)))
    return achados

def ssdp(timeout=3):
    """M-SEARCH. Devolve {ip: [{server, st, location}]}."""
    msg = ("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n"
           'MAN: "ssdp:discover"\r\nMX: 2\r\nST: ssdp:all\r\n\r\n').encode()
    res = {}
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.settimeout(timeout)
    s.sendto(msg, ("239.255.255.250", 1900))
    t0 = time.time()
    while time.time() - t0 < timeout:
        try:
            data, addr = s.recvfrom(4096)
        except socket.timeout:
            break
        d = {}
        for l in data.decode("utf-8", "ignore").split("\r\n"):
            if ":" in l:
                k, v = l.split(":", 1)
                d[k.strip().upper()] = v.strip()
        res.setdefault(addr[0], []).append(
            {"server": d.get("SERVER"), "st": d.get("ST"), "location": d.get("LOCATION")})
    s.close()
    return res

def portas(ip, timeout=0.6):
    def tenta(p):
        with socket.socket() as s:
            s.settimeout(timeout)
            return p if s.connect_ex((ip, p)) == 0 else None
    with concurrent.futures.ThreadPoolExecutor(max_workers=32) as ex:
        return [r for r in ex.map(tenta, PORTAS) if r]

def rtsp(ip, path="/cam/realmonitor?channel=1&subtype=1", porta=554, user=None, senha=None, timeout=3):
    """DESCRIBE. Devolve a linha de status RTSP."""
    req = f"DESCRIBE rtsp://{ip}:{porta}{path} RTSP/1.0\r\nCSeq: 1\r\n"
    if user is not None:
        req += "Authorization: Basic " + base64.b64encode(f"{user}:{senha}".encode()).decode() + "\r\n"
    req += "\r\n"
    with socket.socket() as s:
        s.settimeout(timeout)
        s.connect((ip, porta))
        s.sendall(req.encode())
        return s.recv(1024).decode("utf-8", "ignore").split("\r\n")[0]

CRED = [("root", "root"), ("admin", "admin"), ("root", "vizxv"),
        ("admin", "12345"), ("root", "xc3511"), ("admin", "")]

def telnet(ip, porta=23, timeout=3):
    """Testa credenciais padrao. Devolve (user, senha) ou None."""
    for u, p in CRED:
        try:
            with socket.socket() as s:
                s.settimeout(timeout)
                s.connect((ip, porta))
                time.sleep(0.4); s.recv(1024)
                s.sendall(f"{u}\n".encode()); time.sleep(0.4); s.recv(1024)
                s.sendall(f"{p}\n".encode()); time.sleep(0.6)
                r = s.recv(2048).decode("utf-8", "ignore").lower()
                if any(x in r for x in ("#", "$", ">")) and "incorrect" not in r and "denied" not in r:
                    return u, p
        except Exception:
            pass
    return None

def classificar(ps, oui):
    marcas = []
    mapa = {"tuya": "tuya", "v380": "camera-v380", "rtsp": "camera-rtsp",
            "miio": "xiaomi-miio", "telnet": "telnet-aberto",
            "mqtt": "mqtt", "mqtt-tls": "mqtt"}
    for p in ps:
        if PORTAS.get(p) in mapa:
            marcas.append(mapa[PORTAS[p]])
    if oui in OUI:
        marcas.append("oui:" + OUI[oui])
    return sorted(set(marcas))

def mapear(rede, com_rtsp=False):
    alvos = {}
    for ip, mac in ler_arp():
        if ipaddress.ip_address(ip) in ipaddress.ip_network(rede, strict=False):
            alvos[ip] = mac
    for ip, infos in ssdp().items():
        if ipaddress.ip_address(ip) in ipaddress.ip_network(rede, strict=False):
            alvos.setdefault(ip, "")
            alvos[ip + "#ssdp"] = infos
    saida = []
    for ip, mac in alvos.items():
        if "#ssdp" in ip:
            continue
        ps = portas(ip)
        item = {"ip": ip, "mac": mac, "oui": _oui(mac) if mac else "",
                "fabricante": OUI.get(_oui(mac), "") if mac else "",
                "portas": ps, "marcas": classificar(ps, _oui(mac) if mac else ""),
                "ssdp": alvos.get(ip + "#ssdp", [])}
        if com_rtsp and 554 in ps:
            try:
                item["rtsp"] = rtsp(ip)
            except Exception as e:
                item["rtsp"] = f"erro: {e}"
        if 23 in ps:
            item["telnet_credencial"] = telnet(ip)
        saida.append(item)
    return saida

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--rede", required=True, help="ex: 192.168.55.0/24")
    ap.add_argument("--json", help="grava resultado")
    ap.add_argument("--rtsp", action="store_true", help="testa DESCRIBE nas cameras")
    a = ap.parse_args()
    dados = mapear(a.rede, a.rtsp)
    txt = json.dumps(dados, indent=2, ensure_ascii=False)
    print(txt)
    if a.json:
        open(a.json, "w", encoding="utf-8").write(txt)
