#!/usr/bin/env python3
"""Check Xray subscription nodes and write an offline HTML report."""

import argparse
import base64
import html
import json
import re
import shutil
import socket
import statistics
import subprocess
import tempfile
import time
import uuid
from pathlib import Path
from urllib.parse import parse_qsl, unquote, urlsplit

LIMIT = 2 * 1024 * 1024
PING = "https://www.gstatic.com/generate_204"
DOWNLOAD = "https://speed.cloudflare.com/__down?bytes=5000000"


def decode(value):
    value = "".join(value.split())
    return base64.b64decode(value + "=" * (-len(value) % 4),
                            altchars=b"-_", validate=True).decode("utf-8-sig")


def parse_node(line):
    uri = urlsplit(line)
    protocol = uri.scheme
    query = dict(parse_qsl(uri.query))
    label = unquote(uri.fragment)
    if protocol == "vmess":
        vm = json.loads(decode(line.split("://", 1)[1]))
        address, port = vm["add"], int(vm["port"])
        label = vm.get("ps", "")
        user = {"id": vm["id"], "alterId": int(vm.get("aid") or 0),
                "security": vm.get("scy") or "auto"}
        query = {"type": vm.get("net", "tcp"), "security": vm.get("tls") or "none",
                 **{key: vm.get(key, "") for key in ("host", "path", "sni", "fp", "alpn")}}
        if vm.get("net") == "grpc":
            query["serviceName"] = vm.get("path", "")
            query["mode"] = vm.get("type", "")
        if vm.get("type") == "http" and vm.get("net") == "tcp":
            query["headerType"] = "http"
    elif protocol in {"vless", "trojan", "ss"}:
        if protocol == "ss":
            credentials = uri.netloc.rsplit("@", 1)
            if len(credentials) == 1:
                credentials = decode(credentials[0]).rsplit("@", 1)
            auth, endpoint = credentials
            auth = unquote(auth)
            method, password = (auth if ":" in auth else decode(auth)).split(":", 1)
            server = urlsplit("//" + endpoint)
            address, port = server.hostname, server.port
            if query.get("plugin"):
                raise ValueError("Плагины Shadowsocks не поддерживаются")
            protocol = "shadowsocks"
        else:
            address, port = uri.hostname, uri.port
            if protocol == "vless":
                user = {"id": unquote(uri.username or ""),
                        "encryption": query.get("encryption", "none")}
                if query.get("flow"):
                    user["flow"] = query["flow"]
    else:
        raise ValueError("Неподдерживаемый протокол")

    if not isinstance(address, str) or not address or not port or not 1 <= port <= 65535:
        raise ValueError("Некорректный адрес узла")
    server = {"address": address, "port": port}
    if protocol in {"vmess", "vless"}:
        server["users"] = [user]
        settings = {"vnext": [server]}
    else:
        if protocol == "trojan":
            server["password"] = unquote(uri.username or "")
        else:
            server.update(method=method, password=password)
        settings = {"servers": [server]}

    network = query.get("type") or "tcp"
    security = query.get("security") or ("tls" if protocol == "trojan" else "none")
    stream = {"network": network, "security": security}
    host, path = query.get("host", ""), query.get("path") or "/"
    if network in {"tcp", "raw"}:
        if query.get("headerType") == "http":
            stream["tcpSettings"] = {"header": {"type": "http", "request": {
                "path": [path], "headers": {"Host": host.split(",")} if host else {}}}}
        elif query.get("headerType") not in {None, "", "none"}:
            raise ValueError("Неподдерживаемый тип заголовка")
    elif network == "ws":
        stream["wsSettings"] = {"path": path, "host": host}
    elif network == "grpc":
        stream["grpcSettings"] = {"serviceName": query.get("serviceName", ""),
                                  "multiMode": query.get("mode") == "multi",
                                  "authority": query.get("authority", "")}
    elif network in {"httpupgrade", "xhttp", "splithttp"}:
        key = {"httpupgrade": "httpupgradeSettings", "xhttp": "xhttpSettings",
               "splithttp": "splithttpSettings"}[network]
        stream[key] = {"host": host, "path": path}
        if network != "httpupgrade":
            stream[key]["mode"] = query.get("mode") or "auto"
            if query.get("extra"):
                stream[key]["extra"] = json.loads(query["extra"])
    else:
        raise ValueError("Неподдерживаемый транспорт")
    if security in {"tls", "reality"}:
        tls = {"serverName": query.get("sni") or host or address}
        if query.get("fp"):
            tls["fingerprint"] = query["fp"]
        if security == "tls":
            if query.get("alpn"):
                tls["alpn"] = query["alpn"].split(",")
            stream["tlsSettings"] = tls
        else:
            tls.update(fingerprint=query.get("fp") or "chrome",
                       publicKey=query.get("pbk", ""), shortId=query.get("sid", ""),
                       spiderX=query.get("spx", ""))
            stream["realitySettings"] = tls
    elif security != "none":
        raise ValueError("Неподдерживаемый режим защиты")
    return str(label or "Узел")[:120], {"protocol": protocol, "settings": settings,
                                      "streamSettings": stream}


def probe(port, url, timeout):
    result = subprocess.run(
        ["curl", "-q", "--silent", "--noproxy", "", "--proxy",
         f"socks5h://127.0.0.1:{port}", "--proto", "=https",
         "--max-time", str(timeout), "--fail", "--output", "/dev/null",
         "--max-filesize", "5000000", "--write-out",
         "%{http_code} %{time_starttransfer} %{time_total} %{size_download}", "--", url],
        capture_output=True, text=True, timeout=timeout + 2, check=False)
    if result.returncode:
        return None
    status, latency, elapsed, size = result.stdout.split()
    return int(status), float(latency), float(elapsed), int(size)


def measure(xray, outbound, timeout):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    config = {"log": {"loglevel": "none"},
              "inbounds": [{"listen": "127.0.0.1", "port": port, "protocol": "socks"}],
              "outbounds": [outbound]}
    with tempfile.TemporaryDirectory(prefix="vpn-check-") as directory:
        path = Path(directory) / "config.json"
        path.write_text(json.dumps(config), encoding="utf-8")
        with subprocess.Popen([xray, "run", "-c", str(path)], stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL) as process:
            try:
                for _ in range(60):
                    if process.poll() is not None:
                        return "Ошибка запуска Xray", None, None
                    try:
                        with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                            break
                    except OSError:
                        time.sleep(0.05)
                else:
                    return "Xray не открыл локальный порт", None, None
                samples = []
                for _ in range(3):
                    result = probe(port, PING, timeout)
                    if result and result[0] == 204:
                        samples.append(result[1] * 1000)
                if not samples:
                    return "HTTPS-проверка не прошла", None, None
                latency = statistics.median(samples)
                result = probe(port, DOWNLOAD, timeout)
                if not result or result[0] != 200 or result[3] != 5000000 or result[2] <= 0:
                    return "Подключён · скорость недоступна", latency, None
                speed = result[3] * 8 / result[2] / 1_000_000
                return "Подключён", latency, speed
            finally:
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        process.kill()


def report(rows):
    ordered = sorted(rows, key=lambda row: (row[3] is None, -(row[3] or 0),
                                            row[2] if row[2] is not None else float("inf")))
    table = []
    for name, status, latency, speed in ordered:
        cells = [name, status, "—" if latency is None else f"{latency:.0f}",
                 "—" if speed is None else f"{speed:.2f}"]
        style = "ok" if latency is not None else "bad"
        table.append("<tr>" + "".join(
            f'<td class="{style if index == 1 else ""}">{html.escape(cell)}</td>'
            for index, cell in enumerate(cells)) + "</tr>")
    connected = sum(row[2] is not None for row in rows)
    return f"""<!doctype html>
<html lang="ru"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Проверка VPN</title>
<style>
*{{box-sizing:border-box}} body{{margin:0;background:#0c1323;color:#e5edf8;font:16px system-ui}}
main{{max-width:970px;margin:9vh auto;padding:24px}} h1{{font-size:clamp(36px,7vw,72px);margin:0}}
p{{color:#aabbd2;line-height:1.55}} strong,.ok{{color:#77efd0}} .bad{{color:#ffb6a9}}
section{{overflow:auto;border:1px solid #334661;border-radius:16px;background:#151f33}}
table{{width:100%;border-collapse:collapse;font-variant-numeric:tabular-nums}}
th,td{{text-align:left;padding:14px 18px;border-bottom:1px solid #334661}}
th{{color:#b4d7ff}} td:nth-child(n+3){{text-align:right}} tr:last-child td{{border:0}}
</style>
<main><h1>Проверка VPN</h1><p><strong>{connected} из {len(rows)}</strong> узлов прошли HTTPS-проверку</p>
<section><table><thead><tr><th>Узел</th><th>Статус</th><th>Задержка, мс</th><th>Загрузка, Мбит/с</th></tr></thead>
<tbody>{''.join(table)}</tbody></table></section>
<p>Задержка измерена до первого байта HTTPS-ответа Google через Xray. В отчёте указана медиана успешных попыток из трёх. Скорость рассчитана по загрузке 5 МБ с Cloudflare.</p>
</main></html>"""


def subscription(args):
    if args.subscription_file:
        with args.subscription_file.open("rb") as source:
            data = source.read(LIMIT + 1)
    else:
        url = input("HTTPS-ссылка подписки: ").strip()
        if (urlsplit(url).scheme != "https" or not urlsplit(url).hostname
                or any(c.isspace() or c in '"\\' for c in url)):
            raise ValueError("Требуется корректная HTTPS-ссылка")
        version = args.happ_version
        if not re.fullmatch(r"[0-9]+(?:\.[0-9]+){1,3}", version):
            raise ValueError("Укажите версию Happ в формате X.Y.Z через --happ-version.")
        hwid = uuid.uuid4().hex
        original = urlsplit(url)
        for _ in range(6):
            result = subprocess.run(
                ["curl", "-q", "--silent", "--fail", 
                 "--proto", "=https", "--max-time", "25",
                 "--max-filesize", str(LIMIT), "--user-agent", f"Happ/{version}",
                 "--write-out", "\n%{http_code} %{http_connect} %{redirect_url}", "--config", "-"],
                input=f'url = "{url}"\nheader = "x-hwid: {hwid}"\nheader = "x-app-version: {version}"\n'.encode(), capture_output=True)
            data, _, codes = result.stdout.rpartition(b"\n")
            http, _, remainder = codes.decode("ascii", errors="replace").partition(" ")
            proxy, _, redirect = remainder.partition(" ")
            if proxy.isdecimal() and int(proxy) >= 400:
                raise ValueError(f"Прокси отклонил запрос подписки (HTTP {proxy}).")
            if http.isdecimal() and int(http) >= 400:
                raise ValueError(f"Сервер подписки вернул HTTP {http}. Проверьте ссылку и доступ с этого сервера.")
            if result.returncode:
                raise ValueError(f"Не удалось загрузить подписку (curl {result.returncode})")
            if http not in {"301", "302", "303", "307", "308"}:
                break
            target = urlsplit(redirect)
            if (target.scheme != "https" or target.hostname != original.hostname
                    or (target.port or 443) != (original.port or 443)
                    or target.username is not None
                    or any(c.isspace() or c in '"\\' for c in redirect)):
                raise ValueError("Подписка перенаправляет запрос на другой адрес. Введите конечную HTTPS-ссылку.")
            url = redirect
        else:
            raise ValueError("Слишком много переадресаций подписки.")
    if len(data) > LIMIT:
        raise ValueError("Подписка превышает 2 МБ")
    body = data.decode("utf-8-sig").strip()
    if "://" not in body:
        body = decode(body)
    lines = list(dict.fromkeys(line.strip() for line in body.splitlines() if "://" in line))
    if not lines:
        raise ValueError("Не найдены ссылки на узлы")
    return lines


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--subscription-file", type=Path)
    parser.add_argument("--output", type=Path, default=Path("report.html"))
    parser.add_argument("--xray", default="xray")
    parser.add_argument("--happ-version", default="3.0.0", help="Версия Happ для запроса подписки")
    parser.add_argument("--timeout", type=int, default=15, help="Секунд на один HTTPS-запрос")
    args = parser.parse_args()
    xray = shutil.which(args.xray)
    if not xray or not shutil.which("curl"):
        parser.error("Установите Xray-core и curl")
    if args.timeout <= 0:
        parser.error("--timeout должен быть положительным")
    try:
        lines = subscription(args)
    except (OSError, ValueError, EOFError) as error:
        parser.exit(2, f"Ошибка подписки ({type(error).__name__}). Проверьте ссылку или файл.\n"
                    if type(error) is not ValueError else f"{error}\n")
    rows = []
    for index, line in enumerate(lines, 1):
        try:
            name, outbound = parse_node(line)
        except (ValueError, KeyError, TypeError, AttributeError):
            rows.append((f"Узел {index}", "Формат или параметры не поддерживаются", None, None))
        else:
            try:
                rows.append((name, *measure(xray, outbound, args.timeout)))
            except (OSError, subprocess.TimeoutExpired):
                rows.append((name, "Ошибка выполнения проверки", None, None))
        print(f"[{index}/{len(lines)}] {rows[-1][1]}", flush=True)
    try:
        with args.output.open("x", encoding="utf-8") as output:
            output.write(report(rows))
    except OSError:
        parser.exit(2, "Не удалось создать отчёт. Укажите свободный путь через --output.\n")
    print(f"Отчёт: {args.output.resolve()}")


if __name__ == "__main__":
    main()
