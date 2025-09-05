#!/usr/bin/env python3
"""
Herramienta forense LOCAL para casos M365:
- Ingesta de archivos y carpetas con SHA-256 (streaming + escritura atómica)
- Manifiesto con JSONL/JSON y hash maestro
- Firma Ed25519 del manifest y validación de esquema
- Descarga de evidencias reales vía Microsoft Graph (sign-ins, directory audits, correo y OneDrive)
"""

from __future__ import annotations

import csv
import fnmatch
import hashlib
import io
import json
import logging
import os
import pathlib
import uuid
from datetime import datetime, timedelta, timezone
from logging.handlers import RotatingFileHandler
from typing import List, Tuple

import typer
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from jsonschema import Draft7Validator
from rich import print
from rich.progress import (
    BarColumn,
    Progress,
    SpinnerColumn,
    TextColumn,
    TimeElapsedColumn,
)
from rich.table import Table

# --- App Typer ---
app = typer.Typer(help="TFM Forensic — Herramienta local")

# --- Utilidades de ficheros / hashing -------------------------------------------------
def ensure_dir(p: pathlib.Path):
    p.mkdir(parents=True, exist_ok=True)


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()


def write_jsonl(path: pathlib.Path, rows):
    ensure_dir(path.parent)
    with open(path, "w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")


def atomic_write_bytes(dest: pathlib.Path, data: bytes):
    ensure_dir(dest.parent)
    tmp = dest.with_suffix(dest.suffix + ".tmp")
    with open(tmp, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    tmp.replace(dest)


def copy_and_hash(src: pathlib.Path, dest: pathlib.Path, chunk=1024 * 1024) -> Tuple[str, str]:
    """Copia src→dest en streaming y calcula doble hash. Escritura atómica."""
    ensure_dir(dest.parent)
    tmp = dest.with_suffix(dest.suffix + ".tmp")
    h_src = hashlib.sha256()
    h_dst = hashlib.sha256()
    with open(src, "rb") as fr, open(tmp, "wb") as fw:
        while True:
            buf = fr.read(chunk)
            if not buf:
                break
            h_src.update(buf)
            fw.write(buf)
            h_dst.update(buf)
        fw.flush()
        os.fsync(fw.fileno())
    tmp.replace(dest)
    return h_src.hexdigest(), h_dst.hexdigest()


def _fmt_bytes(n: int) -> str:
    u = ["B", "KB", "MB", "GB", "TB", "PB"]
    i = 0
    f = float(n)
    while f >= 1024 and i < len(u) - 1:
        f /= 1024
        i += 1
    return f"{f:.1f} {u[i]}"


# --- Manifest helpers -----------------------------------------------------------------
def _load_manifest(manifest_path: pathlib.Path):
    if manifest_path.exists():
        return json.loads(manifest_path.read_text(encoding="utf-8"))
    return []


def _save_manifest(manifest_path: pathlib.Path, items: list):
    manifest_path.write_text(json.dumps(items, indent=2, ensure_ascii=False), encoding="utf-8")


def _append_manifest_entry(base: pathlib.Path, rel_path: str, sha256: str, source: str = ""):
    manifest_path = base / "manifest.json"
    items = _load_manifest(manifest_path)
    p = base / rel_path
    try:
        st = p.stat()
        size = st.st_size
        mtime_utc = datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).isoformat()
    except Exception:
        size = None
        mtime_utc = ""
    items.append(
        {
            "id": uuid.uuid4().hex,
            "path": rel_path,
            "sha256": sha256,
            "source": source,
            "size": size,
            "mtime_utc": mtime_utc,
            "ingested_by": os.getenv("USERNAME") or os.getenv("USER") or "unknown",
            "tool_version": "tfm-m365-local/1.0",
            "ts_utc": datetime.utcnow().isoformat() + "Z",
        }
    )
    _save_manifest(manifest_path, items)


def compute_master_hash(rows: list) -> str:
    concat = b""
    for r in rows:
        concat += (r.get("path", "") + r.get("sha256", "") + r.get("ts_utc", "")).encode("utf-8")
    return hashlib.sha256(concat).hexdigest()


# --- Bloqueo de caso ------------------------------------------------------------------
def is_case_locked(case_or_base) -> bool:
    base = pathlib.Path("cases") / case_or_base if isinstance(case_or_base, str) else case_or_base
    return (base / "LOCK").exists()


def check_locked_or_exit(case: str):
    base = pathlib.Path("cases") / case
    if is_case_locked(base):
        print("[red]El caso está BLOQUEADO (archivo LOCK presente). Operación abortada.[/red]")
        raise typer.Exit(code=5)


# --- Logging rotativo por caso --------------------------------------------------------
def get_logger(case: str):
    logs = pathlib.Path("cases") / case / "logs"
    ensure_dir(logs)
    lg = logging.getLogger(f"tfm.{case}")
    if not lg.handlers:
        h = RotatingFileHandler(logs / "forensic.log", maxBytes=2_000_000, backupCount=5, encoding="utf-8")
        fmt = logging.Formatter("%(asctime)s %(levelname)s %(message)s")
        h.setFormatter(fmt)
        lg.addHandler(h)
        lg.setLevel(logging.INFO)
    return lg


# --- Firma Ed25519 del manifest -------------------------------------------------------
KEYS = pathlib.Path("keys")
ensure_dir(KEYS)
PRIV = KEYS / "ed25519_private.key"
PUB = KEYS / "ed25519_public.key"


def _ensure_keys():
    if PRIV.exists() and PUB.exists():
        return
    sk = Ed25519PrivateKey.generate()
    pk = sk.public_key()
    PRIV.write_bytes(
        sk.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    PUB.write_bytes(
        pk.public_bytes(
            encoding=serialization.Encoding.PEM, format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )


def sign_manifest(case: str):
    base = pathlib.Path("cases") / case
    manifest_path = base / "manifest.json"
    if not manifest_path.exists():
        print("[red]No existe manifest.json.[/red]")
        raise typer.Exit(code=1)
    _ensure_keys()
    sk = serialization.load_pem_private_key(PRIV.read_bytes(), password=None)
    sig = sk.sign(manifest_path.read_bytes())
    (base / "manifest.sig").write_bytes(sig)
    print(f"[green]Firmado:[/green] {(base/'manifest.sig').resolve()}")


def verify_signature(case: str):
    base = pathlib.Path("cases") / case
    manifest_path = base / "manifest.json"
    sig_path = base / "manifest.sig"
    if not manifest_path.exists() or not sig_path.exists():
        print("[red]Faltan manifest.json o manifest.sig.[/red]")
        raise typer.Exit(code=1)
    pk = serialization.load_pem_public_key(PUB.read_bytes())
    data = manifest_path.read_bytes()
    sig = sig_path.read_bytes()
    try:
        pk.verify(sig, data)
        print("[green]Firma VÁLIDA.[/green]")
    except Exception:
        print("[red]Firma NO válida.[/red]")
        raise typer.Exit(code=3)


# --- JSON Schema del manifest ---------------------------------------------------------
MANIFEST_ENTRY_SCHEMA = {
    "type": "object",
    "properties": {
        "id": {"type": "string"},
        "path": {"type": "string", "minLength": 1},
        "sha256": {"type": "string", "pattern": "^[a-f0-9]{64}$"},
        "source": {"type": "string"},
        "size": {"type": ["integer", "null"], "minimum": 0},
        "mtime_utc": {"type": "string"},
        "ingested_by": {"type": "string"},
        "tool_version": {"type": "string"},
        "ts_utc": {"type": "string", "minLength": 1},
    },
    "required": ["path", "sha256", "ts_utc"],
    "additionalProperties": True,
}

MANIFEST_SCHEMA = {"type": "array", "items": MANIFEST_ENTRY_SCHEMA}


def _validate_rows_against_schema(rows: list) -> list[str]:
    v = Draft7Validator(MANIFEST_SCHEMA)
    errors = []
    for e in sorted(v.iter_errors(rows), key=lambda x: list(x.absolute_path)):
        path = "/".join([str(p) for p in e.absolute_path]) or "(raíz)"
        errors.append(f"{path}: {e.message}")
    return errors


def validate_manifest(case: str, return_errors: bool = False):
    base = pathlib.Path("cases") / case
    manifest_path = base / "manifest.json"
    rows = _load_manifest(manifest_path)
    errs = _validate_rows_against_schema(rows)
    if return_errors:
        return (len(errs) == 0, errs)
    if errs:
        print("[red]Esquema NO válido.[/red]")
        for msg in errs:
            print(" -", msg)
        raise typer.Exit(code=3)
    print("[green]Esquema válido.[/green]")


# --- Comandos CLI principales (con nombres en español + alias inglés) -----------------
@app.command(name="crear-demo")
def seed_demo(case: str = typer.Argument(..., help="Nombre del caso, p.ej. Caso-Local")):
    """Crea un caso con datos sintéticos: audit/, mail/, files/ y manifest.json."""
    base = pathlib.Path("cases") / case
    for sub in ["audit", "mail/demo.user@local", "files/demo.user@local", "reports", "logs"]:
        ensure_dir(base / sub)

    now = datetime.now(timezone.utc)

    # 1) Auditoría
    signins = [
        {
            "id": f"signin-{i:03d}",
            "createdDateTime": (now - timedelta(hours=i)).isoformat(),
            "userPrincipalName": "demo.user@local",
            "ipAddress": f"192.168.1.{i%255}",
            "status": {"errorCode": 0, "failureReason": "None"},
        }
        for i in range(15)
    ]
    dir_aud = [
        {
            "id": f"audit-{i:03d}",
            "activityDateTime": (now - timedelta(days=i)).isoformat(),
            "activityDisplayName": "Add member to role",
            "initiatedBy": {"user": {"userPrincipalName": "admin@local"}},
            "result": "success",
        }
        for i in range(10)
    ]
    p_signins = base / "audit" / "signins.jsonl"
    p_dir = base / "audit" / "directory_audits.jsonl"
    write_jsonl(p_signins, signins)
    write_jsonl(p_dir, dir_aud)

    # 2) Correo (metadatos)
    msgs = [
        {
            "id": f"msg-{i:03d}",
            "subject": f"Demo subject {i}",
            "from": {"emailAddress": {"address": "sender@example.com"}},
            "toRecipients": [{"emailAddress": {"address": "demo.user@local"}}],
            "receivedDateTime": (now - timedelta(minutes=5 * i)).isoformat(),
            "hasAttachments": (i % 4 == 0),
        }
        for i in range(30)
    ]
    p_mail = base / "mail/demo.user@local" / "messages_meta.jsonl"
    write_jsonl(p_mail, msgs)

    # 3) OneDrive
    items = [
        {
            "id": f"file-{i:03d}",
            "name": f"document_{i}.txt",
            "size": 100 + i,
            "webUrl": f"https://contoso.sharepoint.com/docs/document_{i}.txt",
        }
        for i in range(8)
    ]
    p_files = base / "files/demo.user@local" / "drive_root_list.jsonl"
    write_jsonl(p_files, items)

    for i in range(3):
        f = base / "files/demo.user@local" / f"document_{i}.txt"
        f.write_text(f"Sample content #{i}\nGenerated at {now.isoformat()}\n", encoding="utf-8")

    # 4) Manifiesto
    manifest = []
    for p in [p_signins, p_dir, p_mail, p_files] + list((base / "files/demo.user@local").glob("*.txt")):
        manifest.append(
            {"path": str(p.relative_to(base)), "sha256": sha256_file(p), "ts_utc": now.isoformat()}
        )
    (base / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    print(f"[green]Caso DEMO creado en:[/green] {base.resolve()}")


# alias en inglés
app.command(name="seed-demo")(seed_demo)


@app.command(name="informe")
def report(case: str = typer.Argument(..., help="Nombre del caso")):
    """Muestra tabla de evidencias y calcula un hash maestro del manifiesto."""
    base = pathlib.Path("cases") / case
    manifest_path = base / "manifest.json"
    if not manifest_path.exists():
        print("[red]No existe manifest.json. Ejecuta primero crear-demo o ingesta.[/red]")
        raise typer.Exit(code=1)

    entries = json.loads(manifest_path.read_text(encoding="utf-8"))
    table = Table(title=f"Resumen de evidencias - {case}")
    table.add_column("Ruta", overflow="fold")
    table.add_column("SHA-256", overflow="fold")
    table.add_column("TS (UTC)")

    concat = b""
    for e in entries:
        table.add_row(e["path"], e["sha256"], e["ts_utc"])
        concat += (e["path"] + e["sha256"] + e["ts_utc"]).encode("utf-8")

    print(table)
    master = hashlib.sha256(concat).hexdigest()
    print(f"[bold green]\nSHA-256 maestro del manifiesto:[/bold green] {master}")


app.command(name="report")(report)


@app.command(name="verificar")
def verify(case: str = typer.Argument(..., help="Caso a verificar")):
    """Recalcula hashes y compara con el manifest (muestra barra de progreso)."""
    base = pathlib.Path("cases") / case
    manifest_path = base / "manifest.json"
    lg = get_logger(case)

    if not manifest_path.exists():
        print("[red]No existe manifest.json. Ejecuta primero crear-demo o ingesta.[/red]")
        raise typer.Exit(code=1)

    entries = json.loads(manifest_path.read_text(encoding="utf-8"))
    table = Table(title=f"Verificación de evidencias - {case}")
    table.add_column("Estado")
    table.add_column("Ruta", overflow="fold")
    table.add_column("Esperado", overflow="fold")
    table.add_column("Actual", overflow="fold")

    ok = fail = missing = 0
    with Progress(
        SpinnerColumn(), TextColumn("{task.description}"), BarColumn(), TextColumn("{task.completed}/{task.total}")
    ) as prog:
        t = prog.add_task("Recalculando hashes…", total=len(entries))
        for e in entries:
            rel = e["path"]
            expected = e["sha256"]
            p = base / rel
            if not p.exists():
                table.add_row("[yellow]FALTA[/yellow]", rel, expected, "-")
                lg.warning(f"missing path={rel}")
                missing += 1
            else:
                current = sha256_file(p)
                if current == expected:
                    table.add_row("[green]OK[/green]", rel, expected, current)
                    ok += 1
                else:
                    table.add_row("[red]MAL[/red]", rel, expected, current)
                    lg.error(f"mismatch path={rel} expected={expected} actual={current}")
                    fail += 1
            prog.advance(t)

    print(table)
    print(f"[bold]Resumen:[/bold] OK={ok}  Cambiados={fail}  Faltan={missing}")
    if fail or missing:
        raise typer.Exit(code=2)


app.command(name="verify")(verify)


# --- Ingesta de archivo ---------------------------------------------------------------
@app.command(name="ingestar-archivo")
def add_file(
    case: str = typer.Argument(..., help="Caso"),
    source: str = typer.Argument(..., help="Ruta local del fichero a ingestar"),
    dest_rel: str = typer.Option(None, "--dest-rel", help="Ruta relativa dentro del caso"),
):
    """Copia un archivo local a cases/<caso>/..., calcula SHA-256 y lo añade al manifest."""
    check_locked_or_exit(case)
    base = pathlib.Path("cases") / case
    lg = get_logger(case)

    src = pathlib.Path(source)
    if not src.exists() or not src.is_file():
        print("[red]El archivo de origen no existe.[/red]")
        raise typer.Exit(code=1)

    if dest_rel is None:
        dest_rel = f"files/imports/{src.name}"
    dest_rel_norm = dest_rel.replace("\\", "/")
    dest = base / dest_rel_norm

    src_hash, dst_hash = copy_and_hash(src, dest)
    if src_hash != dst_hash:
        print("[red]ERROR:[/red] Hash origen/destino no coincide en", dest_rel_norm)
        try:
            dest.unlink(missing_ok=True)
        except Exception:
            pass
        lg.error(f"add-file mismatch path={dest_rel_norm} expected={src_hash} actual={dst_hash} src={src.resolve()}")
        raise typer.Exit(code=2)

    _append_manifest_entry(base, dest_rel_norm, dst_hash, source=str(src.resolve()))
    lg.info(f"add-file path={dest_rel_norm} sha256={dst_hash} src={src.resolve()}")
    print(f"[green]Ingestado:[/green] {dest_rel_norm}  SHA-256={dst_hash}")


app.command(name="add-file")(add_file)


# --- Ingesta de carpeta ---------------------------------------------------------------
@app.command(name="ingestar-carpeta")
def add_dir(
    case: str = typer.Argument(..., help="Caso"),
    folder: str = typer.Argument(..., help="Carpeta local a ingestar (recursiva)"),
    prefix: str = typer.Option("files/imports", help="Destino dentro del caso"),
    include: str = typer.Option("", help="Patrones por NOMBRE a INCLUIR (coma). Ej.: *.txt,*.log"),
    exclude: str = typer.Option("", help="Patrones por NOMBRE a EXCLUIR (coma). Ej.: *.tmp,*.bak"),
    path_include: str = typer.Option("", help="Subrutas a INCLUIR (coma). Ej.: logs/,evidencia/"),
    path_exclude: str = typer.Option("", help="Subrutas a EXCLUIR (coma). Ej.: cache/,tmp/"),
    dry_run: bool = typer.Option(False, help="Simula: lista lo que se copiaría y sale"),
    yes: bool = typer.Option(False, "--yes", "-y", help="No pedir confirmación"),
):
    """Ingesta recursiva con filtros por nombre y subruta; streaming + doble hash; logs y progreso."""
    check_locked_or_exit(case)
    base = pathlib.Path("cases") / case
    src = pathlib.Path(folder)
    lg = get_logger(case)

    if not src.exists() or not src.is_dir():
        print("[red]La carpeta de origen no existe o no es carpeta.[/red]")
        raise typer.Exit(code=1)

    inc = [p.strip().lower() for p in include.split(",") if p.strip()]
    exc = [p.strip().lower() for p in exclude.split(",") if p.strip()]
    pi = [s.strip().lower() for s in path_include.split(",") if s.strip()]
    pe = [s.strip().lower() for s in path_exclude.split(",") if s.strip()]

    def match_any(name: str, patterns) -> bool:
        return any(fnmatch.fnmatch(name.lower(), pat) for pat in patterns)

    files: List[pathlib.Path] = []
    total_bytes = 0
    for p in src.rglob("*"):
        if not p.is_file():
            continue
        name = p.name
        if inc and not match_any(name, inc):
            continue
        if exc and match_any(name, exc):
            continue
        rel_for_match = str(p.relative_to(src)).replace("\\", "/").lower()
        if pi and not any(rel_for_match.startswith(s) for s in pi):
            continue
        if pe and any(rel_for_match.startswith(s) for s in pe):
            continue
        files.append(p)
        try:
            total_bytes += p.stat().st_size
        except Exception:
            pass

    print(
        f"[bold]Plan:[/bold] {len(files)} archivos (~{_fmt_bytes(total_bytes)}) "
        f"desde '{src}' → '{prefix}' en el caso '{case}'"
    )
    if not files:
        print("[yellow]No hay archivos que cumplan los filtros.[/yellow]")
        return

    if dry_run:
        for p in files[:10]:
            rel = pathlib.Path(prefix) / p.relative_to(src)
            print(f"  - {p.name} → {rel}")
        if len(files) > 10:
            print(f"  ... y {len(files)-10} más")
        print("[yellow]Dry-run: no se ha copiado nada.[/yellow]")
        return

    if not yes:
        if not typer.confirm("¿Ingestar ahora?"):
            print("[yellow]Cancelado por el usuario.[/yellow]")
            return

    copied = 0
    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TextColumn("{task.completed}/{task.total}"),
        TimeElapsedColumn(),
    ) as progress:
        t = progress.add_task("Copiando y calculando SHA-256…", total=len(files))
        for p in files:
            rel_inside = pathlib.Path(prefix) / p.relative_to(src)
            rel_norm = str(rel_inside).replace("\\", "/")
            dest = base / rel_norm

            src_hash, dst_hash = copy_and_hash(p, dest)
            if src_hash != dst_hash:
                print(f"[red]ERROR:[/red] Hash origen/destino no coincide en {rel_norm}")
                try:
                    dest.unlink(missing_ok=True)
                except Exception:
                    pass
                lg.error(
                    f"add-dir mismatch path={rel_norm} expected={src_hash} actual={dst_hash} src={p.resolve()}"
                )
                raise typer.Exit(code=2)

            _append_manifest_entry(base, rel_norm, dst_hash, source=str(p.resolve()))
            lg.info(f"add-dir path={rel_norm} sha256={dst_hash} src={p.resolve()}")
            copied += 1
            progress.advance(t)

    print(f"[green]Ingestados {copied} archivos[/green] en '{prefix}'")


app.command(name="add-dir")(add_dir)


# --- Reconstruir / Exportar / HTML ----------------------------------------------------
@app.command(name="reconstruir-manifest")
def rebuild_manifest(case: str):
    """Recalcula hash de todos los archivos y reescribe manifest.json (línea base actual)."""
    base = pathlib.Path("cases") / case
    if not base.exists():
        print(f"[red]No existe el caso:[/red] {base}")
        raise typer.Exit(code=1)

    entries = []
    for p in base.rglob("*"):
        if p.is_file() and p.name != "manifest.json":
            rel = str(p.relative_to(base)).replace("\\", "/")
            entries.append({"path": rel, "sha256": sha256_file(p), "ts_utc": datetime.utcnow().isoformat() + "Z"})

    (base / "manifest.json").write_text(json.dumps(entries, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"[green]Manifest reconstruido con {len(entries)} entradas.[/green]")


app.command(name="rebuild-manifest")(rebuild_manifest)


@app.command(name="exportar-csv")
def export_csv(case: str = typer.Argument(..., help="Caso")):
    """Exporta manifest a CSV (path,sha256,ts_utc)."""
    base = pathlib.Path("cases") / case
    manifest_path = base / "manifest.json"
    rows = _load_manifest(manifest_path)
    out = base / "reports" / "manifest.csv"
    ensure_dir(out.parent)
    with open(out, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["path", "sha256", "ts_utc"])
        for r in rows:
            w.writerow([r.get("path", ""), r.get("sha256", ""), r.get("ts_utc", "")])
    print(f"[green]CSV generado:[/green] {out.resolve()}")


app.command(name="export-csv")(export_csv)


@app.command(name="informe-html")
def report_html(case: str = typer.Argument(..., help="Caso")):
    """Genera un HTML simple con la lista de evidencias + hash maestro (QR si está 'qrcode')."""
    base = pathlib.Path("cases") / case
    manifest_path = base / "manifest.json"
    rows = _load_manifest(manifest_path)

    master = compute_master_hash(rows)

    def _make_qr_png_b64(text: str) -> str:
        try:
            import qrcode  # type: ignore
        except Exception:
            return ""
        img = qrcode.make(text)
        buf = io.BytesIO()
        img.save(buf, format="PNG")
        import base64 as _b64

        return "data:image/png;base64," + _b64.b64encode(buf.getvalue()).decode()

    qr_data = _make_qr_png_b64(master)

    def tr(r):
        return f"<tr><td>{r.get('path','')}</td><td><code>{r.get('sha256','')}</code></td><td>{r.get('ts_utc','')}</td></tr>"

    html_rows = "\n".join(tr(r) for r in rows)
    html = f"""<!doctype html>
<html><head><meta charset="utf-8"><title>Informe {case}</title>
<style>
body{{font-family:system-ui;margin:2rem;background:#fafafa}}
.card{{background:#fff;border:1px solid #eee;border-radius:12px;padding:1rem 1.2rem;box-shadow:0 1px 2px rgba(0,0,0,.04)}}
h1{{margin:.2rem 0 1rem 0}}
code{{font-family:ui-monospace,Consolas,monospace}}
table{{border-collapse:collapse;width:100%}}
th,td{{border:1px solid #ddd;padding:.5rem;text-align:left}}
th{{background:#f6f6f6}}
.meta{{display:flex;gap:2rem;align-items:center;flex-wrap:wrap}}
.qr{{width:120px;height:120px;border:1px solid #ddd;border-radius:8px;background:#fff}}
.small{{color:#666;font-size:.9rem}}
</style></head>
<body>
<div class="card">
  <h1>Informe de evidencias — {case}</h1>
  <div class="meta">
    <div>
      <div><b>Total artefactos:</b> {len(rows)}</div>
      <div class="small">Generado UTC: {datetime.utcnow().isoformat()}Z</div>
      <div><b>SHA-256 maestro:</b><br><code>{master}</code></div>
    </div>
    {("<img class='qr' src='"+qr_data+"' alt='QR'/>" if qr_data else "<div class='small'>Instala 'qrcode' para ver el QR</div>")}
  </div>
</div>
<br>
<div class="card">
  <table>
    <tr><th>Ruta</th><th>SHA-256</th><th>Timestamp (UTC)</th></tr>
    {html_rows}
  </table>
</div>
</body></html>"""

    out = base / "reports" / "index.html"
    ensure_dir(out.parent)
    out.write_text(html, encoding="utf-8")
    print(f"[green]HTML generado:[/green] {out.resolve()}")


app.command(name="report-html")(report_html)


# --- Menu simple ----------------------------------------------------------------------
@app.command(name="menu")
def menu():
    """Menú interactivo rápido por consola."""
    from pathlib import Path as _P

    def _auto_dest_rel(prefix: str, src_path: str) -> str:
        try:
            name = _P(src_path).name or "archivo.ext"
            return f"{prefix.rstrip('/')}/{name}"
        except Exception:
            return f"{prefix.rstrip('/')}/archivo.ext"

    print("[bold]TFM Forensic – menú rápido[/bold]")
    case = typer.prompt("Nombre del caso", default="Caso-Local")

    while True:
        print("\n[bold]¿Qué quieres hacer?[/bold]")
        print(" 1) Informe (tabla)")
        print(" 2) Informe HTML")
        print(" 3) Verificar")
        print(" 4) Ingestar archivo")
        print(" 5) Ingestar carpeta")
        print(" 6) Reconstruir manifest")
        print(" 7) Exportar CSV")
        print(" 8) ZIP del caso")
        print(" 9) Cambiar de caso")
        print(" 0) Salir")

        try:
            choice = int(typer.prompt("Selecciona 0–9", default="1"))
        except Exception:
            print("[yellow]Opción no válida.[/yellow]")
            continue

        try:
            if choice == 0:
                print("[green]¡Hasta luego![/green]")
                break
            elif choice == 1:
                report(case)
            elif choice == 2:
                report_html(case)
            elif choice == 3:
                verify(case)
            elif choice == 4:
                src = typer.prompt("Ruta del archivo a ingestar (origen)")
                dest = typer.prompt("Destino relativo dentro del caso", default=_auto_dest_rel("files/imports", src))
                add_file(case, src, dest)
            elif choice == 5:
                folder = typer.prompt("Carpeta a ingestar (origen)", default=".\carpeta_logs")
                prefix = typer.prompt("Prefijo destino dentro del caso", default="files/imports")
                include = typer.prompt("Patrones a INCLUIR (coma, opcional). Ej: *.txt,*.log", default="")
                exclude = typer.prompt("Patrones a EXCLUIR (coma, opcional). Ej: *.tmp,*.bak", default="")
                dry = typer.confirm("¿Hacer primero un dry-run (simulación)?", default=True)
                if dry:
                    add_dir(case, folder, prefix, include=include, exclude=exclude, dry_run=True)
                    if typer.confirm("¿Ejecutar ahora la ingesta real?", default=True):
                        add_dir(case, folder, prefix, include=include, exclude=exclude, dry_run=False, yes=True)
                else:
                    seguro = typer.confirm("¿Ingestar ahora?", default=True)
                    add_dir(case, folder, prefix, include=include, exclude=exclude, dry_run=False, yes=seguro)
            elif choice == 6:
                rebuild_manifest(case)
            elif choice == 7:
                export_csv(case)
            elif choice == 8:
                bag_zip(case)
            elif choice == 9:
                case = typer.prompt("Nuevo nombre de caso", default=case)
                print(f"[green]Caso activo:[/green] {case}")
            else:
                print("[yellow]Opción no válida.[/yellow]")
        except typer.Exit as e:
            print(f"[red]Comando abortado (código {e.exit_code}).[/red]")
        except Exception as ex:
            print(f"[red]Error:[/red] {ex}")


# --- ZIP del caso ---------------------------------------------------------------------
@app.command(name="empaquetar-zip")
def bag_zip(case: str = typer.Argument(..., help="Caso")):
    """Empaqueta todo el caso en un ZIP dentro de cases/<caso>/reports/."""
    import zipfile
    base = pathlib.Path("cases") / case
    out = base / "reports" / f"{case}.zip"
    ensure_dir(out.parent)
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for folder, _, files in os.walk(base):
            for name in files:
                p = pathlib.Path(folder) / name
                if p.resolve() == out.resolve():
                    continue
                z.write(p, arcname=str(p.relative_to(base)))
    print(f"[green]ZIP creado:[/green] {out.resolve()}")


app.command(name="bag-zip")(bag_zip)


# --- Firma / Verificación / Esquema / Bloqueo ----------------------------------------
@app.command(name="firmar-manifest")
def cmd_sign_manifest(case: str = typer.Argument(..., help="Caso")):
    sign_manifest(case)


app.command(name="sign-manifest")(cmd_sign_manifest)


@app.command(name="verificar-firma")
def cmd_verify_signature(case: str = typer.Argument(..., help="Caso")):
    verify_signature(case)


app.command(name="verify-signature")(cmd_verify_signature)


@app.command(name="validar-esquema")
def cmd_validate_schema(case: str = typer.Argument(..., help="Caso")):
    validate_manifest(case, return_errors=False)


app.command(name="validate-schema")(cmd_validate_schema)


@app.command(name="bloquear-caso")
def lock_case(case: str):
    base = pathlib.Path("cases") / case
    ensure_dir(base)
    (base / "LOCK").write_text("LOCKED", encoding="utf-8")
    try:
        for p in base.rglob("*"):
            try:
                os.chmod(p, 0o444)  # r--r--r--
            except Exception:
                pass
    except Exception:
        pass
    print("[green]Caso bloqueado (read-only). Archivo LOCK creado.[/green]")


app.command(name="lock-case")(lock_case)


@app.command(name="desbloquear-caso")
def unlock_case(case: str):
    base = pathlib.Path("cases") / case
    lock = base / "LOCK"
    if lock.exists():
        lock.unlink()
    try:
        for p in base.rglob("*"):
            try:
                os.chmod(p, 0o644)  # rw-r--r--
            except Exception:
                pass
    except Exception:
        pass
    print("[yellow]Caso desbloqueado. Archivo LOCK eliminado.[/yellow]")


app.command(name="unlock-case")(unlock_case)


# --- Descargas reales desde Microsoft Graph -------------------------------------------
# Implementa llamadas a graph_client para traer datos y guardarlos en JSONL + manifest.
GRAPH_BASE = "https://graph.microsoft.com/v1.0"


def _graph_fetch_all(url: str):
    """Itera una colección Graph siguiendo @odata.nextLink."""
    from graph_client import graph_get  # import tardío para evitar ciclos

    results = []
    next_url = url
    while next_url:
        data = graph_get(next_url)
        values = data.get("value")
        if isinstance(values, list):
            results.extend(values)
        else:
            # respuesta no-colección
            return data
        next_url = data.get("@odata.nextLink")
    return results


@app.command(name="descargar-signins")
def pull_signins(case: str):
    """Descarga auditLogs/signIns y guarda en cases/<caso>/audit/signins.jsonl"""
    base = pathlib.Path("cases") / case
    ensure_dir(base / "audit")
    url = f"{GRAPH_BASE}/auditLogs/signIns?$top=100"
    rows = _graph_fetch_all(url)
    out = base / "audit" / "signins.jsonl"
    write_jsonl(out, rows if isinstance(rows, list) else [rows])
    _append_manifest_entry(base, str(out.relative_to(base)).replace("\\", "/"), sha256_file(out))
    print("[green]Sign-ins descargados.[/green]")


app.command(name="pull-signins")(pull_signins)


@app.command(name="descargar-auditorias")
def pull_dir_audit(case: str):
    """Descarga auditLogs/directoryAudits y guarda en cases/<caso>/audit/directory_audits.jsonl"""
    base = pathlib.Path("cases") / case
    ensure_dir(base / "audit")
    url = f"{GRAPH_BASE}/auditLogs/directoryAudits?$top=100"
    rows = _graph_fetch_all(url)
    out = base / "audit" / "directory_audits.jsonl"
    write_jsonl(out, rows if isinstance(rows, list) else [rows])
    _append_manifest_entry(base, str(out.relative_to(base)).replace("\\", "/"), sha256_file(out))
    print("[green]Directory audits descargados.[/green]")


app.command(name="pull-dir-audit")(pull_dir_audit)


@app.command(name="descargar-correo")
def pull_mail(case: str, upn: str = typer.Argument(..., help="UPN del usuario (correo)")):
    """Descarga metadatos de correo del usuario."""
    base = pathlib.Path("cases") / case
    out_dir = base / f"mail/{upn}"
    ensure_dir(out_dir)
    url = (
        f"{GRAPH_BASE}/users/{upn}/messages"
        "?$top=50&$select=id,subject,from,toRecipients,receivedDateTime,hasAttachments&$orderby=receivedDateTime desc"
    )
    rows = _graph_fetch_all(url)
    out = out_dir / "messages_meta.jsonl"
    write_jsonl(out, rows if isinstance(rows, list) else [rows])
    _append_manifest_entry(base, str(out.relative_to(base)).replace("\\", "/"), sha256_file(out))
    print("[green]Metadatos de correo descargados.[/green]")


app.command(name="pull-mail")(pull_mail)


@app.command(name="descargar-drive")
def pull_drive_list(case: str, upn: str = typer.Argument(..., help="UPN del usuario (OneDrive)")):
    """Lista la raíz del OneDrive del usuario."""
    base = pathlib.Path("cases") / case
    out_dir = base / f"files/{upn}"
    ensure_dir(out_dir)
    url = f"{GRAPH_BASE}/users/{upn}/drive/root/children?$top=200&$select=id,name,size,webUrl,lastModifiedDateTime"
    rows = _graph_fetch_all(url)
    out = out_dir / "drive_root_list.jsonl"
    write_jsonl(out, rows if isinstance(rows, list) else [rows])
    _append_manifest_entry(base, str(out.relative_to(base)).replace("\\", "/"), sha256_file(out))
    print("[green]Listado de OneDrive descargado.[/green]")


app.command(name="pull-drive-list")(pull_drive_list)


# --- Main -----------------------------------------------------------------------------
if __name__ == "__main__":
    app()