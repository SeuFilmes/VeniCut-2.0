import time
from dataclasses import dataclass, field


@dataclass
class Camera:
    ip: str
    vendor: str = ""
    modelo: str = ""
    usuario: str = ""
    senha: str = ""
    rtsp: str = ""
    snapshot: str = ""
    onvif: str = ""
    online: bool = False
    erro: str = ""
    autenticada: bool = False


@dataclass
class Device:
    ip: str
    mac: str
    vendor: str = ""
    hostname: str = ""
    state: str = "ok"
    limit_kbps: int = 0
    down: int = 0
    up: int = 0
    ua: str = ""
    modelo: str = ""
    dhcp_name: str = ""
    apelido: str = ""
    ports: list = field(default_factory=list)
    cert: str = ""
    snmp: dict = field(default_factory=dict)
    camera: Camera = None
    sites: list = field(default_factory=list)
    first_seen: float = field(default_factory=time.time)
    last_seen: float = field(default_factory=time.time)

    @property
    def nome(self):
        return self.apelido or self.hostname or self.dhcp_name or self.ip