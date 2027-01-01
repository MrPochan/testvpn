#!/usr/bin/env python3
"""Check VPN configurations using Xray and export offline reports."""
import argparse
import concurrent.futures
import copy
import getpass
import json
import os
import random
import shutil
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import contextmanager
from pathlib import Path

from vpn_config import LIMIT, SERVER_FIELDS, parse, request_subscription
from vpn_report import save

SITES = {"Google": "https://www.gstatic.com/generate_204",
         "YouTube": "https://www.youtube.com/generate_204",
         "Instagram": "https://www.instagram.com/robots.txt"}
DOWNLOAD = "https://speed.cloudflare.com/__down?bytes=5000000"
CURL_ERRORS = {5: "Ошибка DNS прокси", 6: "Ошибка DNS", 7: "Сервер недоступен",
               28: "Тайм-аут", 35: "Ошибка TLS", 51: "Ошибка TLS",
               52: "Пустой ответ сервера", 56: "Соединение прервано",
               60: "Ошибка TLS: сертификат", 97: "SOCKS5 отклонил соединение"}
TRANSIENT = {5, 6, 7, 18, 28, 52, 55, 56, 97}


class Cancelled(Exception):
    pass


def shutdown(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(1)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def activate(stop):
    if stop.is_set():
        raise Cancelled


def current_xray_format(config):
    """Adapt single-server legacy outbound settings to current Xray releases."""
    updated = copy.deepcopy(config)
    for outbound in updated["outbounds"]:
        field = SERVER_FIELDS.get(outbound["protocol"])
        settings = outbound.get("settings", {})
        if field not in settings:
            continue
        servers = settings[field]
        if len(servers) != 1:
            raise ValueError("Эта версия Xray требует отдельный outbound для каждого сервера")
        server = dict(servers[0])
        users = server.pop("users", [])
        if len(users) > 1:
            raise ValueError("Эта версия Xray требует отдельную конфигурацию для каждого пользователя")
        if users:
            server.update(users[0])
        settings.pop(field)
        settings.update(server)
        if "alterId" in settings and not settings["alterId"]:
            settings.pop("alterId")
    return updated


@contextmanager
def tunnel(xray, node, stop):
    activate(stop)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    rule = {"type": "field", "inboundTag": ["test"]}
    if node.balancer:
        rule["balancerTag"] = "pool"
    else:
        rule["outboundTag"] = node.entry
    routing = {"rules": [rule]}
    if node.balancer:
        routing["balancers"] = [node.balancer]
    # A failed routing/balancer selection must never silently use the first VPN.
    config = {"log": {"loglevel": "warning"},
              "inbounds": [{"listen": "127.0.0.1", "port": port, "protocol": "socks",
                            "tag": "test", "settings": {"auth": "noauth", "udp": False}}],
              "outbounds": [{"protocol": "blackhole", "tag": "deny"}, *node.outbounds],
              "routing": routing}
    with tempfile.TemporaryDirectory(prefix="testvpn-") as directory, tempfile.TemporaryFile() as logs:
        path = Path(directory) / "xray.json"
        for attempt in range(2):
            path.write_text(json.dumps(config), encoding="utf-8")
            logs.seek(0)
            logs.truncate()
            with subprocess.Popen([xray, "run", "-c", str(path)], stdout=logs, stderr=logs,
                                  cwd=directory) as process:
                try:
                    for _ in range(60):
                        activate(stop)
                        if process.poll() is not None:
                            logs.seek(0)
                            detail = logs.read(65536).lower()
                            if attempt == 0 and b'has been removed and migrated to flat' in detail:
                                config = current_xray_format(config)
                                break
                            if b"reality" in detail:
                                raise ValueError("Ошибка конфигурации Reality")
                            if b"tls" in detail:
                                raise ValueError("Ошибка конфигурации TLS")
                            raise ValueError("Ошибка запуска Xray: проверьте параметры outbound")
                        try:
                            with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                                pass
                        except OSError:
                            stop.wait(0.05)
                        else:
                            yield port, logs
                            return
                    else:
                        raise ValueError("Xray не открыл локальный SOCKS5")
                finally:
                    shutdown(process)


def probe(port, url, stop, download=False):
    for attempt in range(2):
        activate(stop)
        timeout = "20" if download else "10"
        command = ["curl", "-q", "--silent", "--noproxy", "", "--proxy",
                   f"socks5h://127.0.0.1:{port}", "--proto", "=https",
                   "--connect-timeout", "10", "--max-time", timeout, "--output", "/dev/null",
                   "--max-filesize", "5000000", "--write-out",
                   "%{http_code} %{time_starttransfer} %{time_total} %{size_download}", "--", url]
        with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              text=True) as process:
            try:
                while True:
                    activate(stop)
                    try:
                        output, _ = process.communicate(timeout=0.2)
                        break
                    except subprocess.TimeoutExpired:
                        continue
            finally:
                shutdown(process)
        code, ttfb, duration, count = (output.split() + ["0"] * 4)[:4]
        if process.returncode == 0 and code in {"200", "204"}:
            if not download:
                return float(ttfb) * 1000, ""
            if code == "200" and int(count) == 5_000_000 and float(duration) > 0:
                return int(count) * 8 / float(duration) / 1e6, ""
            return None, "Получен неполный файл"
        if not attempt and (process.returncode in TRANSIENT or code in {"408", "500", "502", "503", "504"}):
            stop.wait(0.2)
            continue
        return None, f"HTTP {code}" if process.returncode == 0 else CURL_ERRORS.get(
            process.returncode, f"Ошибка передачи (curl {process.returncode})")


def measure(xray, node, mode, stop):
    row = {"name": node.name, "status": "skipped", "latency": None, "speed": None,
           "sites": {}, "detail": node.error}
    if node.error:
        return row
    try:
        with tunnel(xray, node, stop) as (port, logs):
            if mode == "extended":
                for name, url in SITES.items():
                    value, error = probe(port, url, stop)
                    row["sites"][name] = {"ms": value, "error": error}
                values = [site["ms"] for site in row["sites"].values() if site["ms"] is not None]
                if values:
                    row["latency"] = statistics.mean(values)
                row["status"] = {0: "failed", 3: "ok"}.get(len(values), "partial")
            else:
                samples = [probe(port, SITES["Google"], stop) for _ in range(3)]
                values = [value for value, _ in samples if value is not None]
                row["status"] = {0: "failed", 3: "ok"}.get(len(values), "partial")
                if values:
                    row["latency"] = statistics.median(values)
                row["sites"]["Google"] = {"ms": row["latency"], "error": next(
                    (error for _, error in samples if error), "")}
            if row["status"] == "failed":
                logs.seek(0)
                detail = logs.read(65536).lower()
                if b"reality" in detail:
                    row["detail"] = "Ошибка соединения Reality"
                elif b"tls" in detail or b"x509" in detail:
                    row["detail"] = "Ошибка TLS"
                else:
                    row["detail"] = next((site["error"] for site in row["sites"].values()), "")
    except (OSError, ValueError) as error:
        row["status"] = "failed"
        row["detail"] = str(error) if type(error) is ValueError else "Не удалось запустить Xray"
    return row


def speed_test(xray, node, stop):
    try:
        with tunnel(xray, node, stop) as (port, _):
            return probe(port, DOWNLOAD, stop, download=True)
    except (ValueError, OSError):
        return None, "Xray не запустился для замера скорости"


def progress(rows, total, start, latest, phase="Доступность"):
    completed = sum(row["status"] != "skipped" for row in rows)
    partial = sum(row["status"] == "partial" for row in rows)
    ok = sum(row["status"] == "ok" for row in rows)
    failed = sum(row["status"] == "failed" for row in rows)
    percent = len(rows) / max(total, 1)
    bar = "█" * int(percent * 20) + "░" * (20 - int(percent * 20))
    remaining = (time.monotonic() - start) / max(len(rows), 1) * (total - len(rows))
    latency = f'{latest["latency"]:.0f} мс' if latest["latency"] is not None else "—"
    speed = f'{latest["speed"]:.1f} Мбит/с' if latest["speed"] is not None else "—"
    text = (f"{phase} | {bar} {percent:.0%} | {len(rows)}/{total} | "
            f"🟢 {ok} 🟡 {partial} 🔴 {failed} ⚪ {len(rows) - completed} | "
            f"{latest['name']} · {latency} · {speed} | ~{remaining:.0f} с")
    print(f"\033[36m{text}\033[0m" if sys.stdout.isatty() else text, flush=True)


def choose(groups, args):
    if args.mode is None and sys.stdin.isatty():
        print("1 — Быстрая\n2 — Расширенная\n3 — Только задержка\n4 — Выбрать конфигурации")
        choice = input("Режим [1]: ").strip() or "1"
        if choice not in {"1", "2", "3", "4"}:
            raise ValueError("Неизвестный режим")
        if choice == "4":
            for index, group in enumerate(groups, 1):
                print(f"{index}. {group.name} ({len(group.nodes)})")
            indexes = {int(value) for value in input("Номера через запятую: ").split(",")}
            if not indexes or not all(1 <= i <= len(groups) for i in indexes):
                raise ValueError("Неверный номер конфигурации")
            choice = input("Режим для выбранных [1/2/3]: ").strip() or "1"
            if choice not in {"1", "2", "3"}:
                raise ValueError("Неизвестный режим")
        else:
            indexes = set(range(1, len(groups) + 1))
        mode = {"1": "quick", "2": "extended", "3": "latency"}[choice]
    else:
        mode = args.mode or "quick"
        indexes = set(range(1, len(groups) + 1))
    sample = args.sample
    if mode == "extended" and sample is None and sys.stdin.isatty() and any(
            len(g.nodes) > 5 for i, g in enumerate(groups, 1) if i in indexes):
        choice = input("В больших конфигурациях проверить [5] случайных узлов или [все]? ").strip().lower()
        sample = "all" if choice in {"all", "все"} else "five"
    selection = set()
    for i, group in enumerate(groups, 1):
        if i not in indexes:
            continue
        valid = [j for j, node in enumerate(group.nodes) if not node.error]
        if mode == "extended" and sample != "all" and len(group.nodes) > 5:
            valid = random.sample(valid, min(5, len(valid)))
        selection.update((i - 1, j) for j in valid)
    return mode, selection


def run(xray, groups, mode, selection, workers):
    output = [{"name": group.name, "nodes": [
        {"name": node.name, "status": "skipped", "latency": None, "speed": None,
         "sites": {}, "detail": node.error or "Не выбран для проверки"}
        for node in group.nodes]} for group in groups]
    stop = threading.Event()
    start = time.monotonic()
    rows = []
    executor = concurrent.futures.ThreadPoolExecutor(max_workers=workers)
    routes = {}
    futures = {}
    try:
        for i, j in sorted(selection):
            node = groups[i].nodes[j]
            key = json.dumps([node.outbounds, node.entry, node.balancer], sort_keys=True)
            routes.setdefault(key, []).append((i, j))
        for aliases in routes.values():
            i, j = aliases[0]
            future = executor.submit(measure, xray, groups[i].nodes[j], mode, stop)
            futures[future] = aliases
        for future in concurrent.futures.as_completed(futures):
            measured = future.result()
            for i, j in futures[future]:
                row = {**measured, "name": groups[i].nodes[j].name}
                output[i]["nodes"][j] = row
                rows.append(row)
                progress(rows, len(selection), start, {**row, "name": groups[i].name})
        if mode == "extended":
            candidates = [aliases for aliases in routes.values()
                          if output[aliases[0][0]]["nodes"][aliases[0][1]]["status"] in {"ok", "partial"}]
            speed_rows = []
            start = time.monotonic()
            for aliases in candidates:
                i, j = aliases[0]
                speed, error = speed_test(xray, groups[i].nodes[j], stop)
                for group_index, node_index in aliases:
                    row = output[group_index]["nodes"][node_index]
                    row["speed"], row["speed_error"] = speed, error
                row = output[i]["nodes"][j]
                speed_rows.append(row)
                progress(speed_rows, len(candidates), start, {**row, "name": groups[i].name}, phase="Скорость")
    finally:
        stop.set()
        for future in futures:
            future.cancel()
        executor.shutdown(wait=True, cancel_futures=True)
    return output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--subscription-file", type=Path, help="Локальный TXT или JSON")
    parser.add_argument("--authorized-export", action="store_true", help="Запросить Bearer-токен админки")
    parser.add_argument("--happ-version", help="Версия Happ; запросить зарегистрированный HWID")
    parser.add_argument("--mode", choices=["quick", "extended", "latency"])
    parser.add_argument("--sample", choices=["five", "all"], help="Выборка расширенного режима")
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--output", type=Path, help="Путь HTML; CSV и JSON рядом")
    parser.add_argument("--xray", default="xray")
    args = parser.parse_args()
    if os.geteuid() == 0:
        parser.error("Запустите тестер от обычного пользователя без sudo.")
    xray = shutil.which(args.xray)
    if not xray or not shutil.which("curl"):
        parser.error("Установите Xray-core и curl")
    if not 1 <= args.workers <= 32:
        parser.error("--workers должен быть от 1 до 32")
    try:
        if args.subscription_file:
            with args.subscription_file.open("rb") as source:
                data = source.read(LIMIT + 1)
        else:
            url = input("HTTPS-ссылка подписки или экспорта: ").strip()
            token = getpass.getpass("Bearer-токен: ") if args.authorized_export else ""
            hwid = getpass.getpass("Зарегистрированный HWID: ").strip() if args.happ_version else None
            data = request_subscription(url, token, happ_version=args.happ_version, hwid=hwid)
        groups = parse(data)
        if not groups:
            raise ValueError("Нет конфигураций для отчёта")
        print(f"\nVPN TESTER\n{'━' * 40}\nКонфигураций: {len(groups)} · Узлов: {sum(len(g.nodes) for g in groups)}")
        mode, selection = choose(groups, args)
        output = run(xray, groups, mode, selection, args.workers)
        for path in save(output, mode, args.output):
            print(path.resolve())
    except KeyboardInterrupt:
        parser.exit(130, "\nПроверка остановлена. Процессы Xray закрыты.\n")
    except (EOFError, OSError, UnicodeError, subprocess.TimeoutExpired):
        parser.exit(2, "Не удалось прочитать подписку или сохранить отчёт.\n")
    except ValueError as error:
        message = str(error) if type(error) is ValueError else "Некорректный формат"
        parser.exit(2, f"{message}\n")


if __name__ == "__main__":
    main()
