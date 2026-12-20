#!/usr/bin/env python3

from __future__ import annotations

import argparse
import csv
import getpass
import re
import shlex
import subprocess
import sys
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

INPUT_COLUMNS = ["Cliente", "Servidor", "OS", "DNS", "Puerto SSH"]
SUMMARY_COLUMNS = INPUT_COLUMNS + ["Estado", "CodigoSalida", "DuracionSeg", "Error", "Log"]

COLUMN_ALIASES = {
    "Cliente": ["cliente"],
    "Servidor": ["servidor"],
    "OS": ["os", "sistema operativo"],
    "DNS": ["dns"],
    "Puerto SSH": ["puerto ssh", "puerto_ssh", "puerto"],
}

def normalize_text(value: str) -> str:
    return re.sub(r"\s+", " ", value.strip().lower())


def read_input(path: Path) -> list[dict[str, str]]:
    with path.open("r", encoding="utf-8-sig", errors="replace", newline="") as fh:
        reader = csv.DictReader(fh)
        headers = reader.fieldnames or []
        normalized = {normalize_text(h): h for h in headers if h is not None}

        mapping: dict[str, str] = {}
        missing: list[str] = []
        for canonical, aliases in COLUMN_ALIASES.items():
            actual = next(
                (normalized[normalize_text(a)] for a in aliases if normalize_text(a) in normalized),
                None,
            )
            if actual is None:
                missing.append(canonical)
            else:
                mapping[canonical] = actual
        if missing:
            raise ValueError(f"Faltan columnas en el encabezado: {', '.join(missing)}")

        rows = [
            {col: (raw.get(mapping[col]) or "").strip() for col in INPUT_COLUMNS}
            for raw in reader
        ]
    return rows


def sanitize_name(value: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", value).strip("._")
    return cleaned or "host"


def build_ssh_command(
    ssh_bin: str, dns: str, port: int, user: str, key: Path | None, connect_timeout: int
) -> list[str]:
    cmd = [
        ssh_bin,
        "-T",
        "-o", "BatchMode=yes",
        "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=/dev/null",
        "-o", "GlobalKnownHostsFile=/dev/null",
        "-o", "LogLevel=ERROR",
        "-o", f"ConnectTimeout={connect_timeout}",
        "-o", "ServerAliveInterval=10",
        "-o", "ServerAliveCountMax=3",
        "-l", user,
        "-p", str(port),
    ]
    if key is not None:
        cmd += ["-i", str(key), "-o", "IdentitiesOnly=yes"]
    cmd += [dns, "sh -s"]
    return cmd


def extract_error(stderr: bytes, returncode: int) -> str:
    lines = [
        line.strip()
        for line in stderr.decode("utf-8", errors="replace").splitlines()
        if line.strip()
    ]
    if lines:
        message = lines[-1]
        if len(message) > 300:
            message = message[:300]
        return message if returncode == 255 else f"rc={returncode}: {message}"
    return f"Codigo de salida {returncode}"


def run_host(
    row: dict[str, str],
    index: int,
    args: argparse.Namespace,
    script_bytes: bytes,
    output_dir: Path,
) -> dict[str, str]:
    result = {col: row[col] for col in INPUT_COLUMNS}
    result.update({"Estado": "", "CodigoSalida": "", "DuracionSeg": "", "Error": "", "Log": ""})

    empty = [col.upper() for col in INPUT_COLUMNS if not row[col]]
    if empty:
        result.update({"Estado": "omitido", "Error": f"Campos faltantes: {', '.join(empty)}"})
        return result

    try:
        port = int(row["Puerto SSH"])
    except ValueError:
        result.update({"Estado": "error", "Error": f"Puerto SSH invalido: {row['Puerto SSH']}"})
        return result

    if not 1 <= port <= 65535:
        result.update({"Estado": "error", "Error": f"Puerto SSH invalido (1-65535): {port}"})
        return result

    cmd = build_ssh_command(args.ssh_bin, row["DNS"], port, args.user, args.key, args.connect_timeout)
    started = time.monotonic()
    stdout = b""
    stderr = b""
    returncode = -1
    error = ""

    try:
        proc = subprocess.run(
            cmd,
            input=script_bytes,
            capture_output=True,
            timeout=args.timeout,
            check=False,
        )
        stdout = proc.stdout or b""
        stderr = proc.stderr or b""
        returncode = proc.returncode
    except subprocess.TimeoutExpired as exc:
        stdout = exc.stdout or b""
        stderr = exc.stderr or b""
        error = f"Timeout ({args.timeout:g}s)"
    except OSError as exc:
        error = f"Error ejecutando ssh: {exc}"

    duration = time.monotonic() - started
    if not error:
        if returncode == 0:
            result["Estado"] = "ok"
        else:
            error = extract_error(stderr, returncode)

    if error:
        result["Estado"] = "error"
        result["Error"] = error
    result["CodigoSalida"] = str(returncode)
    result["DuracionSeg"] = f"{duration:.2f}"

    log_rel = f"logs/{index:04d}_{sanitize_name(row['Servidor'])}.log"
    log_path = output_dir / log_rel
    log_lines = [
        f"# Fecha: {time.strftime('%Y-%m-%d %H:%M:%S')}",
        f"# Cliente: {row['Cliente']}",
        f"# Servidor: {row['Servidor']}",
        f"# OS: {row['OS']}",
        f"# DNS: {row['DNS']}",
        f"# Puerto SSH: {row['Puerto SSH']}",
        f"# Estado: {result['Estado']}",
        f"# Codigo salida: {returncode}",
        f"# Duracion: {result['DuracionSeg']}s",
    ]
    if error:
        log_lines.append(f"# Error: {error}")
    log_lines += [
        "",
        "--- stdout ---",
        stdout.decode("utf-8", errors="replace").rstrip("\n"),
    ]
    stderr_text = stderr.decode("utf-8", errors="replace").rstrip("\n")
    if stderr_text:
        log_lines += ["--- stderr ---", stderr_text]
    log_path.write_text("\n".join(log_lines) + "\n", encoding="utf-8")
    result["Log"] = log_rel
    return result


def write_summary(path: Path, rows: list[dict[str, str]]) -> None:
    with path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=SUMMARY_COLUMNS, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Ejecuta un script remoto por SSH sobre hosts de un CSV."
    )
    parser.add_argument("input", type=Path, help="CSV de entrada")
    parser.add_argument("-u", "--user", required=True, help="Usuario SSH remoto")
    parser.add_argument("--ssh-bin", default="ssh", help="Binario o wrapper SSH a usar (default: ssh)")
    parser.add_argument("-k", "--key", type=Path, default=None, help="Llave privada SSH")
    parser.add_argument("--script", type=Path, default=Path("script_remoto.sh"), help="Script a ejecutar en el host remoto (default: script_remoto.sh)")
    parser.add_argument("-o", "--output", type=Path, default=Path("salida_ssh"), help="Directorio de salida (default: salida_ssh)")
    parser.add_argument("-w", "--workers", type=int, default=10, help="Conexiones en paralelo (default: 10)")
    parser.add_argument("--timeout", type=float, default=60, help="Timeout total por host en segundos (default: 60)")
    parser.add_argument("--connect-timeout", type=int, default=10, help="Timeout de conexion SSH en segundos (default: 10)")
    parser.add_argument("--sudo", action="store_true", help="Pide la contraseña y la inyecta en el script remoto")
    args = parser.parse_args()

    if not args.input.is_file():
        print(f"Error: no existe el archivo {args.input}", file=sys.stderr)
        return 1
    if not args.script.is_file():
        print(f"Error: no existe el script {args.script}", file=sys.stderr)
        return 1
    script_bytes = args.script.read_bytes()
    if not script_bytes.strip():
        print(f"Error: el script {args.script} esta vacio", file=sys.stderr)
        return 1
    if args.key is not None and not args.key.is_file():
        print(f"Error: no existe la llave {args.key}", file=sys.stderr)
        return 1
    if args.workers < 1:
        print("Error: --workers debe ser mayor a 0", file=sys.stderr)
        return 1
    if args.sudo:
        password = getpass.getpass("Contraseña sudo: ")
        script_bytes = b"SUDO_PASS=" + shlex.quote(password).encode() + b"\n" + script_bytes

    try:
        rows = read_input(args.input)
    except ValueError as exc:
        print(f"Error en {args.input}: {exc}", file=sys.stderr)
        return 1

    output_dir = args.output
    (output_dir / "logs").mkdir(parents=True, exist_ok=True)
    summary_path = output_dir / "resumen.csv"

    total = len(rows)
    print(f"Hosts: {total} | workers: {args.workers} | timeout: {args.timeout:g}s | salida: {output_dir}")

    results: list[dict[str, str] | None] = [None] * total
    counts: Counter[str] = Counter()
    done = 0

    executor = ThreadPoolExecutor(max_workers=args.workers)
    futures = {
        executor.submit(run_host, row, i + 1, args, script_bytes, output_dir): i
        for i, row in enumerate(rows)
    }
    try:
        for future in as_completed(futures):
            i = futures[future]
            result = future.result()
            results[i] = result
            done += 1
            counts[result["Estado"]] += 1
            detail = f" ({result['DuracionSeg']}s)" if result["DuracionSeg"] else ""
            error = f" - {result['Error']}" if result["Error"] else ""
            print(f"[{done}/{total}] {result['Estado']:<7} {result['Servidor']}{detail}{error}", flush=True)
    except KeyboardInterrupt:
        for future in futures:
            future.cancel()
        executor.shutdown(wait=False, cancel_futures=True)
        for i, item in enumerate(results):
            if item is None:
                fallback = {col: rows[i][col] for col in INPUT_COLUMNS}
                fallback.update({"Estado": "omitido", "CodigoSalida": "", "DuracionSeg": "", "Error": "Ejecucion interrumpida", "Log": ""})
                results[i] = fallback
        write_summary(summary_path, [r for r in results if r is not None])
        print(f"\nInterrumpido. Resumen parcial en {summary_path}", file=sys.stderr)
        return 130

    executor.shutdown(wait=True)
    write_summary(summary_path, [r for r in results if r is not None])
    print(f"Resumen: ok={counts['ok']} | error={counts['error']} | omitido={counts['omitido']}")
    print(f"Salida: {summary_path} | logs: {output_dir / 'logs'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
