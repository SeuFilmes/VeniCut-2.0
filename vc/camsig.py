"""Assinatura de camera IP por porta e banner."""
import socket

from . import netinfo

PORTAS_ASSINATURA = [37777, 37778, 554, 88, 8000]
BANNERS = ["dahua", "intelbras", "webs", "dvrdvs", "netsurveillance",
           "onvif", "rtsp", "ipcam", "netwave", "mibao"]
TITULOS = ["dahua", "intelbras", "web service", "dvrdvs", "ip camera"]


def banner(ip, porta, timeout=1.5):
    try:
        s = socket.socket()
        s.settimeout(timeout)
        s.connect((ip, porta))
        s.sendall(b"GET / HTTP/1.0\r\nHost: " + ip.encode() + b"\r\n\r\n")
        dados = s.recv(2048)
        s.close()
        return dados.decode("latin-1", "ignore")
    except Exception:
        return ""


def analisar(ip):
    """Retorna dict com portas, banner, se e camera e o fabricante provavel."""
    portas = [p for p in PORTAS_ASSINATURA if netinfo.porta_aberta(ip, p, 0.5)]
    texto = ""
    if 80 in portas:
        texto += banner(ip, 80)
    if 37778 in portas:
        texto += banner(ip, 37778)

    baixo = texto.lower()
    fabricante = ""
    if "dahua" in baixo or "dvrdvs" in baixo:
        fabricante = "Dahua (OEM)"
    elif "intelbras" in baixo:
        fabricante = "Intelbras"
    elif any(t in baixo for t in TITULOS):
        fabricante = "camera IP"

    camera = bool(37777 in portas or 37778 in portas or 554 in portas
                  or fabricante)
    return {"ip": ip, "portas": portas, "banner": texto[:200],
            "camera": camera, "fabricante": fabricante}


def varrer(ips):
    """Analisa uma lista de IPs e devolve so as cameras."""
    achados = []
    for ip in ips:
        r = analisar(ip)
        if r["camera"]:
            achados.append(r)
    return achados