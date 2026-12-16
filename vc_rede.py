"""Deteccao automatica de gateway e MAC. Injetado por INICIAR.py."""
import re
import socket
import subprocess
import time

from scapy.all import ARP, Ether, get_if_addr, get_if_list, getmacbyip, srp

MAC_RE = re.compile(r"^([0-9a-f]{2}[:-]){5}[0-9a-f]{2}$")
BCAST = "ff:ff:ff:ff:ff:ff"
PLACEHOLDER = "02:00:00:00:00:02"
FLAGS = 0x08000000

VPN_PAT = ("radmin", "nordlynx", "nordvpn", "openvpn", "tap-windows", "teredo",
           "tunnel", "isatap", "loopback", "vethernet", "wsl", "docker",
           "vmware", "virtualbox", "hyper-v", "bluetooth")

GW_MAC_OK = False


def _ps(script, timeout=12):
    try:
        return subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
            capture_output=True, text=True, timeout=timeout,
            creationflags=FLAGS).stdout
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
    return any(p in alvo for p in VPN_PAT)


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


def _candidatos_subnet():
    """Fallback: primeiros IPs da propria sub-rede (roteadores usam .1/.254/.250)."""
    ip = _local_ip_for("1.1.1.1") or _local_ip_for("8.8.8.8")
    if not ip:
        try:
            out = subprocess.run(["ipconfig"], capture_output=True, text=True,
                                 timeout=8, creationflags=FLAGS).stdout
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

    for gw, alias in rotas:
        if fisico(alias) and _local_ip_for(gw):
            return gw

    out = _ps("Get-NetIPConfiguration | ForEach-Object { $_.IPv4DefaultGateway.NextHop }")
    for linha in out.splitlines():
        ip = linha.strip()
        if re.match(r"^\d+\.\d+\.\d+\.\d+$", ip) and ip != "0.0.0.0" and _local_ip_for(ip):
            rotas.append((ip, ""))

    for gw, _alias in rotas:
        if _local_ip_for(gw):
            return gw

    try:
        out = subprocess.run(["route", "print", "-4", "0.0.0.0"], capture_output=True,
                             text=True, timeout=8, creationflags=FLAGS).stdout
        for linha in out.splitlines():
            m = re.match(r"\s*0\.0\.0\.0\s+0\.0\.0\.0\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)", linha)
            if m and m.group(1) != "0.0.0.0" and m.group(2) != "0.0.0.0" and _local_ip_for(m.group(1)):
                return m.group(1)
    except Exception:
        pass

    for cand in _candidatos_subnet():
        if resolve_gw_mac(cand, tentativas=2):
            return cand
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


def resolve_gw_mac(gw, tentativas=8):
    if not gw:
        return None
    try:
        m = getmacbyip(gw)
        if m and m != BCAST:
            return m.lower()
    except Exception:
        pass

    def _arp_a():
        try:
            out = subprocess.run(["arp", "-a", gw], capture_output=True, text=True,
                                 timeout=6, creationflags=FLAGS).stdout
            for linha in out.splitlines():
                p = linha.split()
                if len(p) >= 2 and p[0] == gw and re.match(r"^([0-9a-fA-F]{2}[-:]){5}", p[1]):
                    mm = p[1].lower().replace("-", ":")
                    if mm != BCAST:
                        return mm
        except Exception:
            pass
        return None

    m = _arp_a()
    if m:
        return m

    lip = _local_ip_for(gw)
    ifc = iface_for_ip(lip) if lip else None

    for _ in range(tentativas):
        try:
            subprocess.run(["ping", "-n", "1", "-w", "700", gw],
                           capture_output=True, timeout=3, creationflags=FLAGS)
        except Exception:
            pass
        try:
            resp, _ = srp(Ether(dst=BCAST) / ARP(pdst=gw), timeout=2, verbose=0,
                          iface=ifc) if ifc else srp(Ether(dst=BCAST) / ARP(pdst=gw),
                                                     timeout=2, verbose=0)
            for _s, r in resp:
                mm = r[ARP].hwsrc.lower()
                if mm != BCAST:
                    return mm
        except Exception:
            pass
        m = getmacbyip(gw) or _arp_a()
        if m:
            return m.lower().replace("-", ":")
        time.sleep(0.4)
    return None


def mac_gateway(a=None, b=None):
    """Aceita mac_gateway(), mac_gateway('-m_mac') ou mac_gateway(ip, mac)."""
    global GW_MAC_OK
    gw_ip = manual = None
    for v in (a, b):
        if not v:
            continue
        s = str(v).strip()
        if MAC_RE.match(s.lower().replace("-", ":")):
            manual = s.lower().replace("-", ":")
        else:
            gw_ip = s

    if manual:
        GW_MAC_OK = True
        return (gw_ip or _gateway_ip() or "0.0.0.0"), manual

    gw = gw_ip or _gateway_ip()
    if not gw:
        print("[!] Nenhum gateway fisico detectado (VPN ativa? Wi-Fi desligado?).")
        return (None, None)

    print(f"[i] Gateway detectado: {gw}")
    mac = resolve_gw_mac(gw)
    if mac:
        GW_MAC_OK = True
        print(f"[i] MAC do gateway: {mac}")
        lip = _local_ip_for(gw)
        if lip:
            print(f"[i] Interface local: {lip} ({iface_for_ip(lip)})")
        return (gw, mac)

    print(f"\n[!] ARP mudo para {gw}.")
    print("--- tabela ARP ---")
    try:
        print(subprocess.run(["arp", "-a"], capture_output=True, text=True,
                             timeout=8, creationflags=FLAGS).stdout)
    except Exception as e:
        print(e)
    print("------------------")
    try:
        resp = input("MAC do gateway (ENTER = seguir sem relay ARP): ").strip()
    except EOFError:
        resp = ""
    resp = resp.lower().replace("-", ":")
    if MAC_RE.match(resp):
        GW_MAC_OK = True
        return (gw, resp)

    print("[i] Modo degradado: firewall bloqueia, relay ARP desligado.")
    GW_MAC_OK = False
    return (gw, PLACEHOLDER)


def aplicar(ns):
    """Injeta as funcoes no namespace do venicut."""
    ns["_gateway_ip"] = _gateway_ip
    ns["iface_for_ip"] = iface_for_ip
    ns["resolve_gw_mac"] = resolve_gw_mac
    ns["mac_gateway"] = mac_gateway
    ns["GW_MAC_OK"] = False
    print("[vc_rede] deteccao automatica de rede ativa (VPN ignorada)")