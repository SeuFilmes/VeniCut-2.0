#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
vc_watchdog.py - processo independente, lancado pelo venicut.py, que
garante que a rede volta ao normal mesmo se o processo principal morrer
sem rodar o proprio Engine.shutdown() - kill -9/taskkill /F, queda de
energia do processo, crash fatal do interpretador.

Fechar a janela normalmente, Ctrl+C e taskkill (sem /F) ja sao cobertos
dentro do proprio venicut.py (protocol WM_DELETE_WINDOW, signal.signal,
atexit) - este script so faz alguma coisa quando NENHUM daqueles rodou,
porque SIGKILL nao da nenhuma chance de codigo Python do processo
principal executar antes de morrer.

Uso: python vc_watchdog.py <pid_do_processo_principal> <arquivo_estado.json>

Fica dormindo, checando a cada 2s se o PID ainda existe. O venicut.py
grava o arquivo de estado a cada 2s (Engine._estado_loop) e o APAGA no
fim do seu proprio shutdown() normal - entao, quando o PID some:
  - arquivo de estado nao existe mais -> shutdown normal ja rodou e ja
    limpou tudo sozinho, nao ha nada a fazer aqui.
  - arquivo de estado existe -> processo morreu sem limpar, restaura a
    partir do ultimo retrato gravado (no maximo ~2s desatualizado).
"""
import json
import os
import platform
import subprocess
import sys
import time

IS_WIN = platform.system() == "Windows"
CNW = 0x08000000 if IS_WIN else 0
LOG_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "vc_watchdog.log")


def log(msg):
    linha = f"[{time.strftime('%H:%M:%S')}] {msg}"
    print(linha, flush=True)
    try:
        with open(LOG_PATH, "a", encoding="utf-8") as f:
            f.write(linha + "\n")
    except Exception:
        pass


def _run(cmd, timeout=10):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, errors="replace",
                              timeout=timeout, creationflags=CNW)
    except Exception as e:
        log(f"falha rodando {cmd}: {e}")
        return None


def pid_vivo(pid):
    if IS_WIN:
        r = _run(["tasklist", "/FI", f"PID eq {pid}", "/FO", "CSV", "/NH"], timeout=5)
        if r is None:
            return True  # na duvida (tasklist falhou), nao restaura cedo demais
        return str(pid) in (r.stdout or "")
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except Exception:
        return True


def _restaurar_arp_e_ra(estado):
    try:
        from scapy.all import ARP, Ether, IPv6, ICMPv6ND_RA, ICMPv6NDOptSrcLLAddr, sendp
    except Exception as e:
        log(f"scapy indisponivel, pulando restauracao ARP/RA: {e}")
        return

    iface = estado.get("iface")
    gw_ip = estado.get("gw_ip")
    gw_mac = estado.get("gw_mac")
    my_mac = estado.get("my_mac")
    pares = estado.get("pares") or []  # [[ip, mac, state], ...]
    ra_ativo = estado.get("ra_ativo")

    if iface and gw_ip and gw_mac:
        for item in pares:
            try:
                ip, mac = item[0], item[1]
                if not ip or not mac:
                    continue
                for _ in range(6):
                    sendp(Ether(dst=mac) / ARP(op=2, psrc=gw_ip, hwsrc=gw_mac,
                                               pdst=ip, hwdst=mac),
                          iface=iface, verbose=0)
                    sendp(Ether(dst=gw_mac) / ARP(op=2, psrc=ip, hwsrc=mac,
                                                  pdst=gw_ip, hwdst=gw_mac),
                          iface=iface, verbose=0)
                    sendp(Ether(dst="ff:ff:ff:ff:ff:ff") /
                          ARP(op=2, psrc=gw_ip, hwsrc=gw_mac, pdst=ip,
                              hwdst="ff:ff:ff:ff:ff:ff"),
                          iface=iface, verbose=0)
                    time.sleep(0.05)
                log(f"ARP restaurado para {ip} ({mac})")
            except Exception as e:
                log(f"falha restaurando {item}: {e}")
    else:
        log("estado sem iface/gw_ip/gw_mac - pulando restauracao ARP")

    if ra_ativo and iface and my_mac:
        try:
            pkt = (Ether(dst="33:33:00:00:00:01", src=my_mac) /
                   IPv6(src="fe80::1", dst="ff02::1", hlim=255) /
                   ICMPv6ND_RA(chlim=255, routerlifetime=0) /
                   ICMPv6NDOptSrcLLAddr(lladdr=my_mac))
            for _ in range(4):
                sendp(pkt, iface=iface, verbose=0)
                time.sleep(0.1)
            log("RA com routerlifetime=0 enviado (derrubando rota falsa de IPv6)")
        except Exception as e:
            log(f"falha matando RA: {e}")


def _limpar_firewall_windows():
    r = _run(["netsh", "advfirewall", "firewall", "show", "rule", "name=all"], timeout=20)
    if r is None:
        return
    nomes = set()
    for ln in (r.stdout or "").splitlines():
        ln = ln.strip()
        if ":" not in ln:
            continue
        chave, _, valor = ln.partition(":")
        if chave.strip().lower() in ("nome da regra", "rule name"):
            nome = valor.strip()
            if nome.startswith("VC_"):
                nomes.add(nome)
    for nome in nomes:
        _run(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={nome}"], timeout=10)
    if nomes:
        log(f"{len(nomes)} regra(s) de firewall VC_* removida(s)")
    else:
        log("nenhuma regra VC_* encontrada no firewall")


def _restaurar_forwarding_e_firewall(estado):
    modo_fwd = estado.get("modo_fwd")
    if IS_WIN:
        _limpar_firewall_windows()
        if modo_fwd == "sistema":
            _run(["reg", "add",
                  r"HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters",
                  "/v", "IPEnableRouter", "/t", "REG_DWORD", "/d", "0", "/f"])
            _run(["netsh", "interface", "ipv4", "set", "global", "forwarding=disabled"])
            _run(["sc", "stop", "RemoteAccess"])
            log("roteamento do sistema (IPEnableRouter/RemoteAccess) desligado")
    else:
        _run(["sysctl", "-w", "net.ipv4.ip_forward=0"])
        for item in (estado.get("pares") or []):
            ip = item[0] if item else None
            if not ip:
                continue
            for cadeia in ("INPUT", "OUTPUT"):
                _run(["iptables", "-D", cadeia, "-s", ip, "-j", "DROP"])
                _run(["iptables", "-D", cadeia, "-d", ip, "-j", "DROP"])
        log("ip_forward desligado e regras DROP conhecidas removidas")


def restaurar(estado):
    _restaurar_arp_e_ra(estado)
    _restaurar_forwarding_e_firewall(estado)


def main():
    if len(sys.argv) < 3:
        print("uso: vc_watchdog.py <pid> <arquivo_estado.json>")
        sys.exit(1)
    pid = int(sys.argv[1])
    caminho_estado = sys.argv[2]
    log(f"watchdog ativo, vigiando pid={pid}, estado={caminho_estado}")

    while pid_vivo(pid):
        time.sleep(2)

    log(f"pid {pid} sumiu - verificando se precisa restaurar a rede")
    if not os.path.exists(caminho_estado):
        log("arquivo de estado nao existe (shutdown normal ja rodou e limpou) - nada a fazer")
        return

    try:
        with open(caminho_estado, "r", encoding="utf-8") as f:
            estado = json.load(f)
    except Exception as e:
        log(f"nao consegui ler o estado ({e}) - nada a fazer")
        return

    log(f"restaurando a partir do ultimo estado conhecido: {estado}")
    restaurar(estado)
    try:
        os.remove(caminho_estado)
    except Exception:
        pass
    log("restauracao concluida, watchdog encerrando")


if __name__ == "__main__":
    main()
