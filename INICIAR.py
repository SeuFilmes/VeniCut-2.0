import os
import runpy
import sys
import traceback

BASE = os.path.dirname(os.path.abspath(__file__))
os.chdir(BASE)
ALVO = os.path.join(BASE, "venicut.py")

if not os.path.exists(ALVO):
    print("venicut.py nao esta nesta pasta.")
    input("ENTER para sair...")
    raise SystemExit(1)

import vc_rede

ns = runpy.run_path(ALVO, run_name="venicut_mod")
vc_rede.aplicar(ns)
sys.argv = [ALVO] + sys.argv[1:]

try:
    ns["main"]()
except SystemExit:
    pass
except Exception:
    traceback.print_exc()

input("\nPressione ENTER para sair...")