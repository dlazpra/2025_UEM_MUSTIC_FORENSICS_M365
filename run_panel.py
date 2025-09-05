#!/usr/bin/env python3
"""
run_panel.py
Arranca el panel Streamlit usando el intérprete del venv y abre el navegador automáticamente.
Multiplataforma: Windows, macOS y Linux.

Uso:
  python run_panel.py
  python run_panel.py --port 8502
  python run_panel.py --no-browser
"""

import argparse
import os
import sys
import subprocess
import time
import socket
import webbrowser
from pathlib import Path

def venv_python_path(venv_dir: Path) -> Path:
    if os.name == "nt":
        return venv_dir / "Scripts" / "python.exe"
    return venv_dir / "bin" / "python"

def run_checked(cmd, cwd=None):
    print("[CMD]", " ".join(map(str, cmd)))
    return subprocess.run(cmd, cwd=cwd, check=True)

def ensure_env(venv_dir: Path, requirements: Path):
    vpy = venv_python_path(venv_dir)
    if not vpy.exists():
        print("[INFO] No se encontró el venv. Ejecutando setup_env.py ...")
        run_checked([sys.executable, "setup_env.py", "--venv", str(venv_dir), "--requirements", str(requirements)])
        if not vpy.exists():
            sys.exit("[ERROR] No se pudo crear el entorno virtual.")
    # Verifica que streamlit esté instalado
    try:
        run_checked([str(vpy), "-c", "import streamlit,sys; sys.stdout.write(streamlit.__version__)"])
    except subprocess.CalledProcessError:
        print("[INFO] Instalando Streamlit...")
        run_checked([str(vpy), "-m", "pip", "install", "streamlit"])
    return vpy

def port_is_open(host: str, port: int, timeout: float = 0.5) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False

def wait_for_port(host: str, port: int, deadline_seconds: int = 30):
    print(f"[INFO] Esperando a que {host}:{port} esté disponible (máx {deadline_seconds}s) ...")
    start = time.time()
    while time.time() - start < deadline_seconds:
        if port_is_open(host, port):
            return True
        time.sleep(0.3)
    return False

def main():
    parser = argparse.ArgumentParser(description="Arranque del panel Streamlit y apertura del navegador.")
    parser.add_argument("--venv", default=".venv", help="Carpeta del entorno virtual (por defecto .venv)")
    parser.add_argument("--app", default="app.py", help="Archivo de la app Streamlit (por defecto app.py)")
    parser.add_argument("--requirements", default="requirements.txt", help="Ruta a requirements.txt")
    parser.add_argument("--host", default="localhost", help="Host/IP (por defecto localhost)")
    parser.add_argument("--port", default="8501", help="Puerto (por defecto 8501)")
    parser.add_argument("--no-browser", dest="no_browser", action="store_true", help="No abrir el navegador automáticamente")
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parent
    venv_dir = (repo_root / args.venv).resolve()
    app_path = (repo_root / args.app).resolve()
    requirements = (repo_root / args.requirements).resolve()
    host = str(args.host)
    port = str(args.port)

    if not app_path.exists():
        sys.exit(f"[ERROR] No se encontró la aplicación Streamlit: {app_path}")

    vpy = ensure_env(venv_dir, requirements)

    # Lanza Streamlit en segundo plano (no bloquea)
    cmd = [str(vpy), "-m", "streamlit", "run", str(app_path),
           "--server.address", host, "--server.port", port, "--server.headless", "false"]
    print("[INFO] Iniciando Streamlit...")
    proc = subprocess.Popen(cmd, cwd=repo_root)

    url = f"http://{host}:{port}"
    if wait_for_port(host, int(port), deadline_seconds=45):
        print(f"[OK] Servicio disponible en {url}")
        if not args.no_browser:
            try:
                opened = webbrowser.open(url, new=2)  # pestaña nueva si es posible
                print("[INFO] Abriendo navegador..." if opened else "[WARN] No se pudo abrir el navegador automáticamente.")
            except Exception as e:
                print(f"[WARN] Apertura de navegador fallida: {e}")
        else:
            print("[INFO] Apertura automática desactivada (--no-browser).")
    else:
        print(f"[WARN] No se pudo verificar {url} a tiempo. Puedes abrirlo manualmente.")

    # Mantener proceso en primer plano para ver logs; Ctrl+C para salir
    try:
        proc.wait()
    except KeyboardInterrupt:
        print("\n[INFO] Deteniendo Streamlit...")
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()

if __name__ == "__main__":
    main()