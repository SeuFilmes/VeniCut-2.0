"""Intelbras Cloud / P2P: deteccao e estrategia de contorno."""
import re

DOMINIOS_P2P = ["intelbras.com.br", "dahua", "p2p", "cloud", "guardian",
                "remotizze", "mibo", "isic", "dss"]
SERIAL = re.compile(r"\b[A-Z0-9]{8,20}\b")


def eh_p2p(url):
    t = (url or "").lower()
    return any(d in t for d in DOMINIOS_P2P)


def estrategia():
    return (
        "O tunel P2P e cifrado ponta a ponta e nao quebra offline. "
        "Na mesma rede, ignore a nuvem: ataque o IP local nas portas "
        "554/80/37777. Use o sniffer RTSP enquanto o app do dono estiver "
        "aberto na LAN, e o replay de nonce quando o firmware aceitar."
    )