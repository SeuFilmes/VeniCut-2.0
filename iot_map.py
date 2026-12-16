#!/usr/bin/env python3
# iot_map.py - assinatura de aparelho IoT na LAN. Sem dependencia externa.
# Importado pelo venicut.py. Nao roda sozinho (o __main__ e so pra teste).
# Camera/RTSP ficam por conta do proprio venicut (testar_credencial), aqui
# so o que ele ainda nao cobre: portas de IoT, telnet e descoberta SSDP.
import argparse
import concurrent.futures
import ipaddress
import json
import re
import socket
import subprocess
import sys
import time

PORTAS_IOT = (23, 80, 443, 554, 1883, 2323, 5000, 6668, 8080, 8082, 8800,
              8883, 54321)

TIPO = {23: "telnet", 2323: "telnet", 6668: "tuya", 8800: "camera-v380",
        1883: "mqtt", 8883: "mqtt", 554: "camera", 54321: "xiaomi",
        8082: "gravador-web"}

OUI_IOT = {"24:6f:28": "Espressif", "84:f3:eb": "Espressif",
           "a0:20:a6": "Espressif", "5c:cf:7f": "Espressif",
           "30:ae:a4": "Espressif", "3c:71:bf": "Espressif",
           "18:69:d8": "Tuya", "10:d5:61": "Tuya", "d8:1f:12": "Tuya",
           "68:57:2d": "Tuya", "50:02:91": "Tuya"}

CRED = [("root", "root"), ("admin", "admin"), ("root", "vizxv"),
        ("admin", "12345"), ("root", "xc3511"), ("admin", "")]


def _mac(m):
    return (m or "").lower().replace("-", ":")


def _oui(m):
    return _mac(m)[:8]


def _na_faixa(ip, faixa):
    try:
        return ipaddress.ip_address(ip) in faixa
    except ValueError:
        return False


def ler_arp():
    cmd = ["arp", "-a"] if sys.platform.startswith("win") else ["arp", "-an"]
    try:
        txt = subprocess.run(cmd, capture_output=True, text=True, errors="replace",
                             timeout=15).stdout
    except Exception:
        return []
    achados = []
    for linha in txt.splitlines():
        m = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F]{2}[-:][0-9a-fA-F:.\-]{14,17})",
                      linha)
        if m:
            achados.append((m.group(1), m.group(2)))
    return achados


def ssdp(timeout=3):
    msg = ("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n"
           'MAN: "ssdp:discover"\r\nMX: 2\r\nST: ssdp:all\r\n\r\n').encode()
    res = {}
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.settimeout(timeout)
    try:
        s.sendto(msg, ("239.255.255.250", 1900))
    except Exception:
        return res
    t0 = time.time()
    while time.time() - t0 < timeout:
        try:
            dados, addr = s.recvfrom(4096)
        except socket.timeout:
            break
        campos = {}
        for linha in dados.decode("utf-8", "ignore").split("\r\n"):
            if ":" in linha:
                k, v = linha.split(":", 1)
                campos[k.strip().upper()] = v.strip()
        res.setdefault(addr[0], []).append({"servidor": campos.get("SERVER"),
                                            "tipo": campos.get("ST"),
                                            "local": campos.get("LOCATION")})
    s.close()
    return res


def portas(ip, timeout=0.5):
    def tenta(p):
        with socket.socket() as s:
            s.settimeout(timeout)
            return p if s.connect_ex((ip, p)) == 0 else None

    with concurrent.futures.ThreadPoolExecutor(max_workers=24) as ex:
        return [r for r in ex.map(tenta, PORTAS_IOT) if r]


def telnet(ip, porta=23, timeout=3):
    for usuario, senha in CRED:
        try:
            with socket.socket() as s:
                s.settimeout(timeout)
                s.connect((ip, porta))
                time.sleep(0.4)
                s.recv(1024)
                s.sendall(f"{usuario}\n".encode())
                time.sleep(0.4)
                s.recv(1024)
                s.sendall(f"{senha}\n".encode())
                time.sleep(0.6)
                resposta = s.recv(2048).decode("utf-8", "ignore").lower()
                if any(x in resposta for x in ("#", "$", ">")) \
                        and "incorrect" not in resposta and "denied" not in resposta:
                    return {"usuario": usuario, "senha": senha}
        except Exception:
            pass
    return None


def classificar(ps, mac):
    marcas = [TIPO[p] for p in ps if p in TIPO]
    prefixo = _oui(mac)
    if prefixo in OUI_IOT:
        marcas.append("chip:" + OUI_IOT[prefixo])
    return sorted(set(marcas))


def perfil(ip, mac=""):
    ps = portas(ip)
    item = {"ip": ip, "mac": mac, "portas": ps,
            "chip": OUI_IOT.get(_oui(mac), ""), "marcas": classificar(ps, mac)}
    if 23 in ps:
        item["telnet"] = telnet(ip)
    return item


def mapear(rede):
    faixa = ipaddress.ip_network(rede, strict=False)
    alvos = {}
    for ip, mac in ler_arp():
        if _na_faixa(ip, faixa):
            alvos[ip] = mac
    for ip in ssdp():
        if _na_faixa(ip, faixa):
            alvos.setdefault(ip, "")
    saida = []
    for ip in sorted(alvos, key=lambda x: ipaddress.ip_address(x)):
        mac = alvos[ip]
        ps = portas(ip)
        item = {"ip": ip, "mac": mac, "portas": ps,
                "chip": OUI_IOT.get(_oui(mac), ""), "marcas": classificar(ps, mac)}
        if 23 in ps:
            item["telnet"] = telnet(ip)
        saida.append(item)
    return saida


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--rede", required=True)
    ap.add_argument("--json")
    a = ap.parse_args()
    txt = json.dumps(mapear(a.rede), indent=2, ensure_ascii=False)
    print(txt)
    if a.json:
        open(a.json, "w", encoding="utf-8").write(txt)
