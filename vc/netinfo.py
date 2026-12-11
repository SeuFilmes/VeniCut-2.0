import ipaddress
import os
import platform
import re
import socket
import subprocess
import time

from scapy.all import ARP, Ether, conf, get_if_hwaddr, sendp, srp

IS_WIN = platform.system() == "Windows"
IS_LINUX = platform.system() == "Linux"


def run(cmd, timeout=12):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except Exception:
        return None


def is_admin():
    if IS_WIN:
        try:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    try:
        return os.geteuid() == 0
    except Exception:
        return False


def norm(mac):
    return mac.lower().replace("-", ":") if mac else ""


def mac_valido(mac):
    if not mac or mac in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
        return False
    try:
        if int(mac.split(":")[0], 16) & 1:
            return False
    except Exception:
        return False
    return True


def ifaces():
    return list(conf.ifaces.values())


def achar_iface(nome):
    for it in conf.ifaces.values():
        alvo = (str(it.name) + " " + str(getattr(it, "description", ""))).lower()
        if nome.lower() in alvo:
            return it
    return None


def rota_padrao():
    return conf.route.route("8.8.8.8")


def mac_da_iface(iface):
    return norm(getattr(iface, "mac", None) or get_if_hwaddr(iface))


def rede(cidr):
    return ipaddress.ip_network(cidr, strict=False)


def rede_local(iface, iface_name, my_ip):
    try:
        if IS_LINUX:
            out = run(["ip", "-o", "-4", "addr", "show", "dev", iface_name])
            m = re.search(r"inet (\d+\.\d+\.\d+\.\d+)/(\d+)", (out.stdout if out else "") or "")
            if m:
                return ipaddress.ip_network(f"{m.group(1)}/{m.group(2)}", strict=False)
        elif IS_WIN:
            alias = getattr(iface, "description", "") or iface_name
            out = run(["powershell", "-NoProfile", "-Command",
                       f"(Get-NetIPAddress -InterfaceAlias '{alias}' "
                       f"-AddressFamily IPv4).PrefixLength"])
            if out and out.stdout:
                p = re.search(r"\d+", out.stdout)
                if p:
                    return ipaddress.ip_network(f"{my_ip}/{p.group(0)}", strict=False)
    except Exception:
        pass
    return None


def arp_cache(ip=None):
    out = run(["arp", "-a", ip] if (IS_WIN and ip) else
              (["arp", "-a"] if IS_WIN else ["ip", "neigh"]))
    txt = (out.stdout if out else "") or ""
    pares = []
    for m in re.finditer(r"(\d+\.\d+\.\d+\.\d+)\s+([0-9a-f]{2}(?:[:-][0-9a-f]{2}){5})",
                         txt, re.I):
        mac = norm(m.group(2))
        if mac_valido(mac):
            pares.append((m.group(1), mac))
    return pares


def resolver_mac(ip, iface):
    for _ in range(5):
        run(["ping", "-n", "1", "-w", "1000", ip] if IS_WIN
            else ["ping", "-c", "1", "-W", "1", ip])
        try:
            sendp(Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=ip), iface=iface, verbose=0)
        except Exception:
            pass
        time.sleep(0.5)
        for end, mac in arp_cache(ip):
            if end == ip:
                return mac
        try:
            ans, _ = srp(Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=ip),
                         iface=iface, timeout=2, verbose=0)
            for _, r in ans:
                return norm(r.hwsrc)
        except Exception:
            pass
    return None


def ligar_forward_sistema():
    if IS_LINUX:
        run(["sysctl", "-w", "net.ipv4.ip_forward=1"])
        return True
    if not IS_WIN:
        return False
    run(["sc", "config", "RemoteAccess", "start=", "auto"])
    run(["sc", "start", "RemoteAccess"])
    time.sleep(1.5)
    r = run(["sc", "query", "RemoteAccess"])
    if not (r and "RUNNING" in (r.stdout or "").upper()):
        return False
    run(["reg", "add", r"HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters",
         "/v", "IPEnableRouter", "/t", "REG_DWORD", "/d", "1", "/f"])
    run(["netsh", "interface", "ipv4", "set", "global", "forwarding=enabled"])
    return True


def desligar_forward_sistema():
    if IS_LINUX:
        run(["sysctl", "-w", "net.ipv4.ip_forward=0"])
    elif IS_WIN:
        run(["reg", "add", r"HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters",
             "/v", "IPEnableRouter", "/t", "REG_DWORD", "/d", "0", "/f"])


def porta_aberta(ip, porta, timeout=1.0):
    try:
        with socket.socket() as s:
            s.settimeout(timeout)
            return s.connect_ex((ip, porta)) == 0
    except Exception:
        return False