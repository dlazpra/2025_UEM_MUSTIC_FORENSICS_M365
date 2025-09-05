#!/usr/bin/env python3
"""
setup_env.py
Crea un entorno virtual (.venv), actualiza pip/setuptools/wheel e instala requirements.txt.
Funciona en Windows, macOS y Linux sin depender del shell (cmd/bash/PowerShell).
"""

import argparse
import os
import sys
import subprocess
from pathlib import Path
import venv

def pyver_check(min_major=3, min_minor=8):
    if sys.version_info < (min_major, min_minor):
        sys.exit(f"[ERROR] Se requiere Python >= {min_major}.{min_minor}. "
                 f"Versión detectada: {sys.version.split()[0]}")

def venv_python_path(venv_dir: Path) -> Path:
    if os.name == "nt":
        return venv_dir / "Scripts" / "python.exe"
    return venv_dir / "bin" / "python"

def run(cmd, cwd=None, check=True):
    print("[CMD]", " ".join(map(str, cmd)))
    return subprocess.run(cmd, cwd=cwd, check=check)

def create_or_recreate_venv(venv_dir: Path, recreate: bool):
    if recreate and venv_dir.exists():
        # Borrado seguro del venv
        import shutil
        print(f"[INFO] Eliminando venv existente: {venv_dir}")
        shutil.rmtree(venv_dir)
    if not venv_dir.exists():
        print(f"[INFO] Creando entorno virtual en: {venv_dir}")
        builder = venv.EnvBuilder(with_pip=True, upgrade=False, clear=False)
        builder.create(venv_dir)
    else:
        print(f"[OK] Ya existe el entorno virtual: {venv_dir}")

def main():
    parser = argparse.ArgumentParser(description="Bootstrap de entorno virtual y dependencias.")
    parser.add_argument("--venv", default=".venv", help="Carpeta del entorno virtual (por defecto .venv)")
    parser.add_argument("--recreate", action="store_true", help="Recrear el venv desde cero")
    parser.add_argument("--requirements", default="requirements.txt", help="Ruta a requirements.txt")
    args = parser.parse_args()

    pyver_check(3, 8)

    repo_root = Path(__file__).resolve().parent
    venv_dir = (repo_root / args.venv).resolve()
    requirements = (repo_root / args.requirements).resolve()

    create_or_recreate_venv(venv_dir, args.recreate)
    vpy = venv_python_path(venv_dir)
    if not vpy.exists():
        sys.exit("[ERROR] No se localizó el intérprete del venv.")

    # Actualizar instalador
    run([str(vpy), "-m", "pip", "install", "--upgrade", "pip", "setuptools", "wheel"])

    # Instalar requirements si existe
    if requirements.exists():
        run([str(vpy), "-m", "pip", "install", "-r", str(requirements)])
    else:
        print(f"[WARN] No se encontró {requirements.name}. Omite instalación de dependencias.")

    print("\n[OK] Entorno listo.")
    print(f"    - Venv: {venv_dir}")
    print(f"    - Python del venv: {vpy}")
    print("Siguientes pasos típicos:")
    print("  - Ejecutar panel:    python run_panel.py")
    print("  - Ayuda de la CLI:   ", f"{vpy} m365_forensic.py --help")

if __name__ == "__main__":
    main()