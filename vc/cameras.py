import base64
import threading
import time
import urllib.request

from PIL import Image

from . import config, netinfo
from .models import Camera


def montar_rtsp(ip, user, senha, canal=1):
    return f"rtsp://{user}:{senha}@{ip}:554/cam/realmonitor?channel={canal}&subtype=0"


def montar_snapshot(ip, user, senha):
    return f"http://{user}:{senha}@{ip}/cgi-bin/snapshot.cgi"


def testar_credencial(ip, user, senha, timeout=1.5):
    import subprocess
    url = montar_rtsp(ip, user, senha)
    cmd = ["ffprobe", "-v", "error", "-rtsp_transport", "tcp",
           "-timeout", str(int(timeout * 1000000)), "-i", url]
    r = netinfo.run(cmd, timeout=6)
    return bool(r and r.returncode == 0)


def descobrir(ip, onvif_xaddr=""):
    """Monta ficha de camera e tenta credencial padrao."""
    cam = Camera(ip=ip, onvif=onvif_xaddr)
    for user, senha in config.CREDS:
        if testar_credencial(ip, user, senha):
            cam.usuario, cam.senha = user, senha
            cam.autenticada = True
            cam.rtsp = montar_rtsp(ip, user, senha)
            cam.snapshot = montar_snapshot(ip, user, senha)
            cam.online = True
            break
    return cam


def reboot(ip, user, senha):
    url = f"http://{ip}/cgi-bin/magicBox.cgi?action=reboot"
    req = urllib.request.Request(url)
    token = base64.b64encode(f"{user}:{senha}".encode()).decode()
    req.add_header("Authorization", "Basic " + token)
    try:
        with urllib.request.urlopen(req, timeout=5):
            return True
    except Exception:
        return False


class Stream:
    """Le RTSP via ffmpeg e entrega quadros PIL."""

    def __init__(self, url, callback, largura=320):
        self.url = url
        self.cb = callback
        self.largura = largura
        self.proc = None
        self.ativo = False
        self.ultimo = None

    def start(self):
        import subprocess
        cmd = ["ffmpeg", "-v", "error", "-rtsp_transport", "tcp",
               "-i", self.url, "-an", "-f", "mjpeg", "-q:v", "7",
               "-vf", f"scale={self.largura}:-1", "pipe:1"]
        try:
            self.proc = subprocess.Popen(cmd, stdout=subprocess.PIPE,
                                         stderr=subprocess.DEVNULL)
            self.ativo = True
            threading.Thread(target=self._ler, daemon=True).start()
            return True
        except Exception:
            return False

    def _ler(self):
        buf = b""
        while self.ativo and self.proc:
            try:
                bloco = self.proc.stdout.read(8192)
            except Exception:
                break
            if not bloco:
                break
            buf += bloco
            ini = buf.find(b"\xff\xd8")
            fim = buf.find(b"\xff\xd9", ini + 2) if ini >= 0 else -1
            if ini >= 0 and fim > ini:
                jpg = buf[ini:fim + 2]
                buf = buf[fim + 2:]
                try:
                    img = Image.open(__import__("io").BytesIO(jpg))
                    img.load()
                    self.ultimo = img
                    self.cb(img)
                except Exception:
                    pass
        self.ativo = False

    def stop(self):
        self.ativo = False
        if self.proc:
            try:
                self.proc.kill()
            except Exception:
                pass