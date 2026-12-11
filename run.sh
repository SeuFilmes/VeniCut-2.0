#!/bin/bash

# Eleva para root se necessário
if [ "$EUID" -ne 0 ]; then
  sudo "$0" "$@"
  exit $?
fi

# Detecta o interpretador Python
PYTHON_EXE=""
for cmd in python3 python py; do
  if command -v "$cmd" >/dev/null 2>&1; then
    PYTHON_EXE="$cmd"
    break
  fi
done

if [ -z "$PYTHON_EXE" ]; then
  echo "Python não encontrado. Instale o Python 3.14+."
  exit 1
fi

# Instala dependências se necessário
if ! "$PYTHON_EXE" -c "import scapy" >/dev/null 2>&1; then
  echo "Instalando dependências..."
  "$PYTHON_EXE" -m pip install --quiet scapy
fi

if ! "$PYTHON_EXE" -c "import mitmproxy" >/dev/null 2>&1; then
  echo "Instalando mitmproxy..."
  "$PYTHON_EXE" -m pip install --quiet mitmproxy
fi

# Verifica se libpcap está instalado
if ! ldconfig -p | grep -q libpcap; then
  echo ""
  echo "[AVISO] libpcap não encontrado. Sem ele o scapy não captura pacotes."
  echo "        Instale com: sudo apt install libpcap-dev (Debian/Ubuntu)"
  echo "                     sudo yum install libpcap-devel (CentOS/RHEL)"
  echo "                     sudo dnf install libpcap-devel (Fedora)"
  echo ""
  read -p "Pressione Enter para continuar..."
fi

# Executa o venicut.py
"$PYTHON_EXE" "$(dirname "$0")/venicut.py" "$@"