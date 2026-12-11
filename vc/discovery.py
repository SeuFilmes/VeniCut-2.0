import re
import socket
import ssl
import threading
import time
import uuid

from scapy.all import ARP, Ether, IP, UDP, SNMP, SNMPget, SNMPvarbind, \
    ASN1_OID, ASN1_STRING, sendp, srp, srp1

from . import netinfo

ONVIF_ADDR = ("239.255.255.250", 3702)
SSDP_ADDR = ("239.255.255.250", 1900)
PORTAS = [80, 443, 554, 8000, 8080, 8443, 37777, 34567]

PROBE = """<?xml version="1.0" encoding="UTF-8"?>
<e:Envelope xmlns:e="http://www.w3.org/2003/05/soap-envelope"
 xmlns:w="http://schemas.xmlsoap.org/ws/2004/08/addressing"
 xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery"
 xmlns:dn="http://www.onvif.org/ver10/network/wsdl">
<e:Header><w:MessageID>uuid:{uid}</w:MessageID>
<w:To e:mustUnderstand="true">urn:schemas-xmlsoap-org:ws:2005:04:discovery</w:To>
<w:Action e:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</w:Action>
</e:Header><e:Body><d:Probe><d:Types>dn:NetworkVideoTransmitter</d:Types></d:Probe>
</e:Body></e:Envelope>"""


def sweep(iface, cidr, callback):
    hosts = [str(h) for h in cidr.hosts()][:1024]
    sem = threading.Semaphore(64)

    def ping(alvo):
        with sem:
            netinfo.run(["ping", "-n", "1", "-w", "700", alvo]
                        if netinfo.IS_WIN else ["ping", "-c", "1", "-W", "1", alvo],
                        timeout=4)

    ts = [threading.Thread(target=ping, args=(h,), daemon=True) for h in hosts]
    for t in ts:
        t.start()
    for t in ts:
        t.join()

    achados = {}
    for ip, mac in netinfo.arp_cache():
        try:
            if netinfo.rede(ip) and ip in [str(h) for h in []]:
                pass
        except Exception:
            pass
        achados[ip] = mac

    try:
        ans, _ = srp(Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=str(cidr)),
                     iface=iface, timeout=4, retry=2, verbose=0)
        for _, r in ans:
            if netinfo.mac_valido(netinfo.norm(r.hwsrc)):
                achados[r.psrc] = netinfo.norm(r.hwsrc)
    except Exception:
        pass

    for ip, mac in achados.items():
        callback(ip, mac)
    return len(achados)


def varredura_portas(ip, timeout=0.6):
    abertas = []
    for p in PORTAS:
        if netinfo.porta_aberta(ip, p, timeout):
            abertas.append(p)
    return abertas


def onvif(iface, my_ip, timeout=3):
    """WS-Discovery: retorna {ip: xaddrs}."""
    achados = {}
    uid = str(uuid.uuid4())
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        s.settimeout(timeout)
        msg = PROBE.format(uid=uid).encode()
        s.sendto(msg, ONVIF_ADDR)
        fim = time.time() + timeout
        while time.time() < fim:
            try:
                dados, origem = s.recvfrom(65535)
            except socket.timeout:
                break
            txt = dados.decode(errors="ignore")
            m = re.search(r"<[^>]*XAddrs[^>]*>([^<]+)<", txt)
            if m:
                achados[origem[0]] = m.group(1).strip()
    except Exception:
        pass
    finally:
        s.close()
    return achados


def ssdp(timeout=2):
    achados = {}
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.settimeout(timeout)
        msg = ("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n"
               'MAN: "ssdp:discover"\r\nMX: 2\r\nST: ssdp:all\r\n\r\n').encode()
        s.sendto(msg, SSDP_ADDR)
        fim = time.time() + timeout
        while time.time() < fim:
            try:
                dados, origem = s.recvfrom(65535)
            except socket.timeout:
                break
            txt = dados.decode(errors="ignore")
            m = re.search(r"(?i)^server:\s*(.+)$", txt, re.M)
            achados[origem[0]] = m.group(1).strip() if m else "ssdp"
    except Exception:
        pass
    finally:
        s.close()
    return achados


def snmp(ip, community="public", timeout=2):
    """GET sysDescr e sysName."""
    oids = ["1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.5.0"]
    out = {}
    for oid in oids:
        try:
            pkt = (IP(dst=ip) / UDP(sport=161, dport=161) /
                   SNMP(community=community, PDU=SNMPget(
                       varbindlist=[SNMPvarbind(oid=ASN1_OID(oid))])))
            r = srp1(pkt, timeout=timeout, verbose=0)
            if r and SNMP in r:
                for vb in r[SNMP].PDU.varbindlist:
                    if ASN1_STRING in vb:
                        out[str(vb.oid.val)] = vb.value.decode(errors="ignore")
        except Exception:
            pass
    return out


def certificado(ip, porta=443, timeout=2):
    """Pega CN e SAN do certificado TLS."""
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((ip, porta), timeout) as s:
            with ctx.wrap_socket(s) as ss:
                der = ss.getpeercert(binary_form=True)
        txt = der.decode("latin-1")
        cns = re.findall(r"\x55\x04\x03.{0,4}([\w\-. ]{3,40})", txt)
        return " | ".join(sorted(set(c.strip() for c in cns))[:3])
    except Exception:
        return ""