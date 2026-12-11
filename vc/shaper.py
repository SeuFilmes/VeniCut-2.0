import threading

from . import netinfo


class Shaper:
    def __init__(self, iface_name, total_kbit=200000):
        self.iface = iface_name
        self.total = total_kbit
        self.limits = {}
        self.lock = threading.Lock()
        self.ok = False

    def start(self):
        if netinfo.IS_LINUX:
            r = netinfo.run(["tc", "qdisc", "add", "dev", self.iface, "root",
                             "handle", "1:", "htb", "default", "30"])
            if r and r.returncode == 0:
                netinfo.run(["tc", "class", "add", "dev", self.iface, "parent", "1:",
                             "classid", "1:30", "htb", "rate", f"{self.total}kbit"])
                self.ok = True
        elif netinfo.IS_WIN:
            r = netinfo.run(["powershell", "-NoProfile", "-Command",
                             "Get-Command New-NetQosPolicy | Out-Null"])
            self.ok = bool(r and r.returncode == 0)
        return self.ok

    def limitar(self, ip, kbps):
        with self.lock:
            self.limits[ip] = int(kbps)
            self._aplicar(ip, int(kbps))

    def limpar(self, ip):
        with self.lock:
            self.limits.pop(ip, None)
            if netinfo.IS_WIN:
                netinfo.run(["powershell", "-NoProfile", "-Command",
                             f"Remove-NetQosPolicy -Name 'VC_{ip.replace('.', '_')}' "
                             f"-PolicyStore ActiveStore -Confirm:$false"])
            elif netinfo.IS_LINUX:
                self._rebuild()

    def _aplicar(self, ip, kbps):
        if netinfo.IS_WIN:
            nome = f"VC_{ip.replace('.', '_')}"
            netinfo.run(["powershell", "-NoProfile", "-Command",
                         f"Remove-NetQosPolicy -Name '{nome}' -PolicyStore ActiveStore "
                         f"-Confirm:$false"])
            netinfo.run(["powershell", "-NoProfile", "-Command",
                         f"New-NetQosPolicy -Name '{nome}' "
                         f"-IPDstPrefixMatchCondition '{ip}/32' "
                         f"-ThrottleRateActionBitsPerSecond {kbps * 1000} "
                         f"-PolicyStore ActiveStore -Confirm:$false"])
        elif netinfo.IS_LINUX:
            self._rebuild()

    def _rebuild(self):
        netinfo.run(["tc", "qdisc", "del", "dev", self.iface, "root"])
        netinfo.run(["tc", "qdisc", "add", "dev", self.iface, "root",
                     "handle", "1:", "htb", "default", "30"])
        netinfo.run(["tc", "class", "add", "dev", self.iface, "parent", "1:",
                     "classid", "1:30", "htb", "rate", f"{self.total}kbit"])
        idx = 100
        for ip, kbps in self.limits.items():
            netinfo.run(["tc", "class", "add", "dev", self.iface, "parent", "1:",
                         "classid", f"1:{idx}", "htb", "rate", f"{kbps}kbit",
                         "ceil", f"{kbps}kbit"])
            netinfo.run(["tc", "filter", "add", "dev", self.iface, "parent", "1:",
                         "protocol", "ip", "prio", "1", "u32", "match", "ip",
                         "dst", f"{ip}/32", "flowid", f"1:{idx}"])
            idx += 1

    def stop(self):
        if netinfo.IS_LINUX:
            netinfo.run(["tc", "qdisc", "del", "dev", self.iface, "root"])
        elif netinfo.IS_WIN:
            for ip in list(self.limits):
                self.limpar(ip)