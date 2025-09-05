# Panel Streamlit para TFM Forensic
from __future__ import annotations

import hashlib
from pathlib import Path
from typing import List, Tuple

import streamlit as st

import graph_client as gc
import m365_forensic as mf
from m365_forensic import (
    add_dir,
    add_file,
    bag_zip,
    ensure_dir,
    export_csv,
    rebuild_manifest,
    report_html,
    sha256_file,
    validate_manifest,
    _load_manifest,
)

CASES_DIR = Path("cases")


# --- Helpers UI -----------------------------------------------------------------------
def list_cases() -> List[str]:
    if not CASES_DIR.exists():
        return []
    return sorted([p.name for p in CASES_DIR.iterdir() if p.is_dir()])


def verify_case(case: str, fail_fast: bool = False):
    """Calcula el estado de cada entrada del manifest (OK/MAL/FALTA)."""
    base = CASES_DIR / case
    manifest_path = base / "manifest.json"
    rows = _load_manifest(manifest_path)
    results = []
    ok = fail = missing = 0

    for e in rows:
        rel = e.get("path", "")
        expected = e.get("sha256", "")
        p = base / rel
        if not p.exists():
            status = "FALTA"
            current = ""
            missing += 1
        else:
            current = sha256_file(p)
            if current == expected:
                status = "OK"
                ok += 1
            else:
                status = "MAL"
                fail += 1

        results.append({"Estado": status, "Ruta": rel, "Esperado": expected, "Actual": current})
        if fail_fast and status != "OK":
            break

    return results, {"ok": ok, "fail": fail, "missing": missing, "total": len(rows)}


def compute_master_hash(rows: list[dict]) -> str:
    concat = b""
    for r in rows:
        concat += (r.get("path", "") + r.get("sha256", "") + r.get("ts_utc", "")).encode("utf-8")
    return hashlib.sha256(concat).hexdigest()


# --- Config UI ------------------------------------------------------------------------
st.set_page_config(page_title="TFM Forensic", page_icon="🧰", layout="wide")
st.title("TFM Forensic ")


# --- Sidebar: selección/creación de caso ----------------------------------------------
with st.sidebar:
    st.header("Caso")
    cases = list_cases()
    default_case = cases[0] if cases else "Caso-Local"
    case = st.text_input("Nombre del caso", value=default_case)
    col1, col2 = st.columns(2)
    with col1:
        if st.button("Crear demo", use_container_width=True):
            mf.seed_demo(case)  # función de Python (no CLI)
            st.success(f"Caso DEMO creado: {case}")
    with col2:
        if st.button("Reconstruir manifest", use_container_width=True):
            rebuild_manifest(case)
            st.success("Manifest reconstruido")

    st.divider()
    st.caption("Pestañas rápidas")
    if st.button("Exportar CSV"):
        export_csv(case)
        out = CASES_DIR / case / "reports" / "manifest.csv"
        if out.exists():
            st.download_button("Descargar manifest.csv", out.read_bytes(), file_name="manifest.csv")

    if st.button("Informe HTML"):
        report_html(case)
        out = CASES_DIR / case / "reports" / "index.html"
        if out.exists():
            st.download_button("Descargar informe.html", out.read_bytes(), file_name="informe.html")

    if st.button("Archivo comprimido del caso"):
        bag_zip(case)
        out = CASES_DIR / case / "reports" / f"{case}.zip"
        if out.exists():
            st.download_button(f"Descargar {case}.zip", out.read_bytes(), file_name=f"{case}.zip")

    st.divider()
    st.subheader("Validación")
    if st.button("Validar manifiesto"):
        ok, errs = validate_manifest(case, return_errors=True)
        if ok:
            st.success("Esquema VÁLIDO.")
        else:
            st.error("Esquema NO válido.")
            with st.expander("Ver errores"):
                for e in errs:
                    st.write(f"- {e}")

    st.divider()
    st.subheader("Firma")
    colA, colB = st.columns(2)
    with colA:
        if st.button("Firmar manifiesto"):
            try:
                mf.sign_manifest(case)
                st.success("Manifiesto firmado (manifest.sig).")
            except SystemExit as e:
                st.error(f"Error al firmar (código {e.code}). ¿Existe manifest.json?")
            except Exception as ex:
                st.error(f"Error al firmar: {ex}")
    with colB:
        if st.button("Verificar firma"):
            try:
                mf.verify_signature(case)
                st.success("Firma VÁLIDA.")
            except SystemExit:
                st.error("Firma NO válida o faltan manifest.json/manifest.sig.")
            except Exception as ex:
                st.error(f"Error al verificar: {ex}")

    sig_file = CASES_DIR / case / "manifest.sig"
    pub_key = Path("keys") / "ed25519_public.key"
    colD, colE = st.columns(2)
    with colD:
        if sig_file.exists():
            st.download_button(
                "Descargar manifest.sig", data=sig_file.read_bytes(), file_name="manifest.sig", mime="application/octet-stream"
            )
        else:
            st.caption("Aún no hay manifest.sig")
    with colE:
        if pub_key.exists():
            st.download_button(
                "Descargar clave pública", data=pub_key.read_bytes(), file_name="ed25519_public.key", mime="application/x-pem-file"
            )
        else:
            st.caption("La clave pública se crea al firmar")

    st.divider()
    st.subheader("Bloqueo del caso")
    c1, c2 = st.columns(2)
    with c1:
        if st.button("Bloquear (read-only)"):
            mf.lock_case(case)
            st.success("Caso bloqueado.")
    with c2:
        if st.button("Desbloquear"):
            mf.unlock_case(case)
            st.success("Caso desbloqueado.")


# --- Pestañas principales -------------------------------------------------------------
tab_graph, tab_rep, tab_verify, tab_addfile, tab_adddir = st.tabs(
    ["☁️ Microsoft 365 (Graph)", "📋 Informe", "🧪 Verificar", "📄 Ingestar archivo", "📁 Ingestar carpeta"]
)

# ==== Microsoft 365 (Graph) ===========================================================
with tab_graph:
    st.subheader("Configurar Graph")
    tenant = st.text_input("Tenant ID (GUID)")
    client = st.text_input("Client ID (App Registration)")
    c1, c2 = st.columns(2)
    with c1:
        if st.button("Guardar configuración"):
            try:
                gc.save_config(tenant, client)
                st.success("Configuración guardada en graph_config.json")
            except Exception as ex:
                st.error(f"Error guardando config: {ex}")
    with c2:
        if st.button("Iniciar sesión (Device Code)"):
            try:
                token = gc.device_login()
                st.success("Inicio de sesión correcto.")
                st.code(token[:64] + "...", language="text")
            except Exception as ex:
                st.error(f"Error en login: {ex}")

    st.divider()
    st.subheader("Pruebas rápidas")
    colA, colB, colC = st.columns(3)
    with colA:
        if st.button("Probar /me"):
            try:
                data = gc.graph_get("https://graph.microsoft.com/v1.0/me?$select=displayName,mail,userPrincipalName,id")
                st.json(data)
            except Exception as ex:
                st.error(f"Error: {ex}")
    with colB:
        if st.button("Los 5 sign-ins más importantes "):
            try:
                data = gc.graph_get("https://graph.microsoft.com/v1.0/auditLogs/signIns?$top=5")
                st.json(data)
            except Exception as ex:
                st.error(f"Error: {ex}")
    with colC:
        if st.button("Los 5 directoryAudits mas importantes "):
            try:
                data = gc.graph_get("https://graph.microsoft.com/v1.0/auditLogs/directoryAudits?$top=5")
                st.json(data)
            except Exception as ex:
                st.error(f"Error: {ex}")

    st.divider()
    st.subheader("Descarga de evidencias")
    user = st.text_input("UPN del usuario (ej. demo.user@tenant.onmicrosoft.com)", "")
    col1, col2, col3, col4 = st.columns(4)
    with col1:
        if st.button("Descargar Sign-ins"):
            try:
                mf.pull_signins(case)
                st.success("Sign-ins descargados al caso.")
            except Exception as ex:
                st.error(f"Error: {ex}")
    with col2:
        if st.button("Descargar Directory Audits"):
            try:
                mf.pull_dir_audit(case)
                st.success("Directory audits descargados al caso.")
            except Exception as ex:
                st.error(f"Error: {ex}")
    with col3:
        if st.button("Descargar Mail (meta)"):
            if not user:
                st.warning("Indica un UPN primero.")
            else:
                try:
                    mf.pull_mail(case, user)
                    st.success("Metadatos de correo descargados al caso.")
                except Exception as ex:
                    st.error(f"Error: {ex}")
    with col4:
        if st.button("Descargar OneDrive (lista raíz)"):
            if not user:
                st.warning("Indica un UPN primero.")
            else:
                try:
                    mf.pull_drive_list(case, user)
                    st.success("Listado de OneDrive descargado al caso.")
                except Exception as ex:
                    st.error(f"Error: {ex}")

# ==== Reporte =========================================================================
with tab_rep:
    st.subheader("Resumen de evidencias")
    base = CASES_DIR / case
    rows = _load_manifest(base / "manifest.json")
    if not rows:
        st.info("No hay manifest.json. Crea demo o ingesta algo.")
    else:
        st.dataframe(rows, use_container_width=True, hide_index=True)
        master = compute_master_hash(rows)
        st.code(f"SHA-256 maestro: {master}", language="text")

        sig_status = "ℹ️ Sin firma"
        try:
            mf.verify_signature(case)
            sig_status = "✅ Firma válida"
        except SystemExit:
            sig_status = "❌ Firma NO válida"
        except Exception:
            sig_status = "ℹ️ Sin firma"
        st.caption(f"Estado de firma: **{sig_status}**")

        ok_schema, errs_schema = mf.validate_manifest(case, return_errors=True)
        if ok_schema:
            st.caption("Esquema: ✅ válido")
        else:
            st.caption("Esquema: ❌ NO válido")
            with st.expander("Ver errores de esquema"):
                for e in errs_schema:
                    st.write(f"- {e}")

# ==== Verificación ====================================================================
with tab_verify:
    st.subheader("Verificación de integridad")
    ff = st.checkbox("Fail-fast (parar al primer problema)", value=False)
    if st.button("Verificar ahora"):
        with st.status("Verificando...", expanded=True) as status:
            results, summary = verify_case(case, fail_fast=ff)
            status.update(label="Verificación completada", state="complete")
        st.dataframe(results, use_container_width=True, hide_index=True)
        st.success(
            f"OK={summary['ok']}  MAL={summary['fail']}  FALTAN={summary['missing']}  Total={summary['total']}"
        )

# ==== Ingestar archivo ================================================================
with tab_addfile:
    st.subheader("Ingestar un archivo")
    uploaded = st.file_uploader("Selecciona un archivo local", type=None)
    default_dest = st.text_input("Destino relativo dentro del caso", "files/imports/archivo.ext")
    if st.button("Ingestar archivo"):
        if not uploaded:
            st.warning("Sube primero un archivo.")
        else:
            tmp_dir = Path(".tmp_uploads")
            ensure_dir(tmp_dir)
            tmp_path = tmp_dir / uploaded.name
            tmp_path.write_bytes(uploaded.getbuffer())
            add_file(case, str(tmp_path), default_dest)
            st.success(f"Ingestado en {default_dest}")

# ==== Ingestar carpeta ================================================================
with tab_adddir:
    st.subheader("Ingestar una carpeta completa ")
    folder = st.text_input("Ruta de la carpeta origen (ej. D:\\MUSTIC\\logs o ./carpeta_logs)", "./carpeta_logs")
    prefix = st.text_input("Prefijo destino dentro del caso", "files/imports")
    include = st.text_input("Patrones a INCLUIR. Ej: *.txt,*.log", "")
    exclude = st.text_input("Patrones a EXCLUIR. Ej: *.tmp,*.bak", "")
    path_include = st.text_input("Subrutas a INCLUIR. Ej.: logs/,evidencia/", "")
    path_exclude = st.text_input("Subrutas a EXCLUIR. Ej.: cache/,tmp/", "")
    dry = st.checkbox("Simular (dry-run)", value=True)

    if st.button("Ejecutar ingesta de carpeta"):
        if not Path(folder).exists():
            st.error("La carpeta origen no existe.")
        else:
            with st.status("Procesando carpeta...", expanded=True) as status:
                add_dir(
                    case,
                    folder,
                    prefix,
                    include=include,
                    exclude=exclude,
                    path_include=path_include,
                    path_exclude=path_exclude,
                    dry_run=dry,
                    yes=not dry,
                )
                status.update(label="Ingesta completada", state="complete")
            st.success("Hecho.")