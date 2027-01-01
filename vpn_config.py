"""Read authorized subscriptions and isolate the outbound graphs used by Xray."""
import copy
import hashlib
import ipaddress
import json
import re
import socket
import subprocess
from dataclasses import dataclass
from urllib.parse import urlsplit

from vpn_formats import decode, parse_node

LIMIT = 2 * 1024 * 1024
SKIP = {"direct", "freedom", "blackhole", "block", "dns", "loopback"}
SERVER_FIELDS = {"vless": "vnext", "vmess": "vnext", "trojan": "servers",
                 "shadowsocks": "servers", "socks": "servers", "http": "servers"}
FORBIDDEN = {"downloadsettings", "certificatefile", "keyfile", "allowinsecure",
             "verifycertificatebyname", "tcpfastopen", "interface", "mark",
             "addressportstrategy", "fragment", "noises", "echconfiglist",
             "finalmask", "udpmasks", "tcpmasks", "customsockopt", "redirect",
             "dialer", "certificates", "echconfig", "echforcequery", "masquerade"}
SENSITIVE = re.compile(r"https?://\S+|[\w+.-]+://\S+|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}|"
                       r"[A-Za-z0-9_+/=-]{24,}|(?:token|secret|password|uuid|ключ|пароль)\s*[:=]\s*\S+",
                       re.IGNORECASE)


@dataclass
class Node:
    name: str
    outbounds: list
    entry: str = "entry"
    error: str = ""
    balancer: dict | None = None


@dataclass
class Group:
    name: str
    nodes: list


def label(value, fallback, secrets=()):
    if not isinstance(value, str):
        return fallback
    value = "".join(c for c in value if c.isprintable())[:180]
    for secret in secrets:
        if secret:
            value = value.replace(secret, "[скрыто]")
    return SENSITIVE.sub("[скрыто]", value).strip() or fallback


def secret_values(value):
    if isinstance(value, dict):
        for key, item in value.items():
            if key.lower() in {"id", "password", "pass", "token", "key", "publickey",
                              "privatekey", "shortid", "username", "user", "email"} and isinstance(item, str):
                yield item
            else:
                yield from secret_values(item)
    elif isinstance(value, list):
        for item in value:
            yield from secret_values(item)


def public_ips(host, port):
    if not isinstance(host, str) or not host or "%" in host:
        raise ValueError("Некорректный адрес")
    try:
        addresses = [ipaddress.ip_address(host)]
    except ValueError:
        try:
            addresses = list(dict.fromkeys(ipaddress.ip_address(entry[4][0])
                                           for entry in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)))
        except socket.gaierror:
            raise ValueError("Ошибка DNS") from None
    if not addresses or any(not ip.is_global or ip.is_multicast or ip.is_reserved
                            or getattr(ip, "ipv4_mapped", None)
                            or getattr(ip, "sixtofour", None)
                            or getattr(ip, "teredo", None) for ip in addresses):
        raise ValueError("Локальный, приватный или служебный адрес")
    return [str(ip) for ip in sorted(addresses, key=lambda ip: ip.version)]


def request_subscription(url, token="", *, happ_version=None, hwid=None):
    try:
        parsed = urlsplit(url)
        port = parsed.port or 443
    except ValueError:
        raise ValueError("Некорректная HTTPS-ссылка") from None
    host = parsed.hostname
    if (parsed.scheme != "https" or not host or parsed.username is not None
            or any(c.isspace() or c in '"\\' for c in url)):
        raise ValueError("Требуется корректная HTTPS-ссылка")
    if token and not re.fullmatch(r"[!-~]{1,4096}", token):
        raise ValueError("Недопустимый формат Bearer-токена")
    user_agent = "TestVPN/1.0"
    if happ_version is not None:
        if not re.fullmatch(r"[0-9]{1,6}(?:\.[0-9]{1,6}){1,3}", happ_version):
            raise ValueError("Укажите версию Happ в формате X.Y.Z.")
        if not hwid or not re.fullmatch(r"[!-~]{1,256}", hwid):
            raise ValueError("Введите зарегистрированный HWID без пробелов.")
        user_agent = f"Happ/{happ_version}"
    elif hwid is not None:
        raise ValueError("Укажите версию Happ для передачи HWID.")
    addresses = public_ips(host, port)
    resolved = ",".join(f"[{ip}]" if ":" in ip else ip for ip in addresses)
    directives = f"url = {json.dumps(url, ensure_ascii=False)}\n"
    if token:
        directives += f"header = {json.dumps('Authorization: Bearer ' + token)}\n"
    if happ_version is not None:
        directives += f"header = {json.dumps('X-HWID: ' + hwid)}\n"
        directives += f"header = {json.dumps('X-App-Version: ' + happ_version)}\n"
    result = subprocess.run(
        ["curl", "-q", "--silent", "--noproxy", "*", "--proto", "=https",
         "--resolve", f"{host}:{port}:{resolved}", "--globoff", "--connect-timeout", "10",
         "--max-time", "20", "--max-filesize", str(LIMIT), "--user-agent", user_agent,
         "--write-out", "\n%{http_code}", "--config", "-"],
        input=directives.encode(), capture_output=True, timeout=22)
    data, _, code = result.stdout.rpartition(b"\n")
    errors = {b"401": "HTTP 401 · требуется авторизация", b"403": "HTTP 403 · доступ запрещён",
              b"404": "HTTP 404 · подписка не найдена", b"429": "HTTP 429 · лимит запросов"}
    if code in errors:
        raise ValueError(errors[code])
    if result.returncode:
        raise ValueError(f"Ошибка загрузки подписки (curl {result.returncode})")
    if not code.startswith(b"2"):
        if code.startswith(b"3"):
            raise ValueError("Введите конечный HTTPS-адрес авторизованного экспорта")
        raise ValueError(f"Ошибка загрузки подписки (HTTP {code.decode('ascii')})")
    return data


def validate_fields(value):
    if isinstance(value, dict):
        for key, item in value.items():
            if key.lower() in FORBIDDEN and item:
                raise ValueError("Небезопасный параметр outbound")
            validate_fields(item)
    elif isinstance(value, list):
        for item in value:
            validate_fields(item)


def normalize_outbound(raw):
    protocol = raw.get("protocol")
    if protocol not in SERVER_FIELDS:
        raise ValueError("Протокол пока не поддерживается безопасным режимом")
    clean = copy.deepcopy({key: raw[key] for key in ("protocol", "settings", "streamSettings",
                                                    "proxySettings", "mux") if key in raw})
    validate_fields(clean)
    settings = clean["settings"]
    servers = settings.get(SERVER_FIELDS[protocol], [settings] if "address" in settings else [])
    if not isinstance(servers, list) or not servers:
        raise ValueError("Нет адреса VPN-сервера")
    stream = clean.setdefault("streamSettings", {})
    network = stream.get("network", "tcp")
    if network not in {"tcp", "raw", "ws", "grpc", "xhttp", "splithttp", "httpupgrade"}:
        raise ValueError("Неподдерживаемый транспорт")
    security = stream.get("security", "none")
    if security not in {"none", "tls", "reality"}:
        raise ValueError("Неподдерживаемый режим защиты")
    if security in {"tls", "reality"} and len(servers) > 1:
        if not stream.get(f"{security}Settings", {}).get("serverName"):
            raise ValueError("Для нескольких TLS-серверов нужен явный serverName")
    for server in servers:
        host = server["address"]
        port = server["port"]
        if type(port) is not int or not 1 <= port <= 65535:
            raise ValueError("Некорректный порт")
        server["address"] = public_ips(host, port)[0]
        if security in {"tls", "reality"}:
            settings = stream.setdefault(f"{security}Settings", {})
            if not settings.get("serverName"):
                settings["serverName"] = host
        transport_key = {"ws": "wsSettings", "httpupgrade": "httpupgradeSettings",
                         "xhttp": "xhttpSettings", "splithttp": "splithttpSettings"}.get(network)
        if transport_key and len(servers) == 1:
            settings = stream.setdefault(transport_key, {})
            if not settings.get("host") and not any(k.lower() == "host" for k in settings.get("headers", {})):
                settings["host"] = host
    return clean


def config_group(config, index):
    raw = config.get("outbounds", [config] if "protocol" in config else [])
    if not isinstance(raw, list) or not all(isinstance(item, dict) for item in raw):
        raise ValueError("outbounds должен быть массивом объектов")
    secrets = tuple(secret_values(config))
    group = Group(label(config.get("remarks"), f"Конфигурация {index}", secrets), [])
    tags = {}
    for outbound in raw:
        tag = outbound.get("tag")
        if isinstance(tag, str) and tag:
            if tag in tags:
                raise ValueError("Повторяющийся тег outbound")
            tags[tag] = outbound

    prepared = {}
    for number, outbound in enumerate(raw, 1):
        try:
            prepared[id(outbound)] = normalize_outbound(outbound)
        except (ValueError, KeyError, TypeError, AttributeError) as error:
            prepared[id(outbound)] = str(error) if type(error) is ValueError else "Некорректный outbound"

    def graph(entries):
        result, names, active = [], {}, set()

        def visit(outbound):
            key = id(outbound)
            if key in active:
                raise ValueError("Цикл в цепочке outbound")
            if key in names:
                return names[key]
            clean = prepared[key]
            if isinstance(clean, str):
                raise ValueError(clean)
            clean = copy.deepcopy(clean)
            name = names[key] = f"vpn-{len(names):08d}"
            clean["tag"] = name
            result.append(clean)
            active.add(key)
            for settings, field in ((clean.get("proxySettings", {}), "tag"),
                                    (clean["streamSettings"].get("sockopt", {}), "dialerProxy")):
                if settings.get(field):
                    dependency = tags.get(settings[field])
                    if dependency is None:
                        raise ValueError("Не найдена зависимость outbound")
                    settings[field] = visit(dependency)
            active.remove(key)
            return name

        return result, [visit(entry) for entry in entries]

    seen = set()
    for number, outbound in enumerate(raw, 1):
        if outbound.get("protocol") in SKIP:
            continue
        name = label(outbound.get("remarks") or outbound.get("tag"), f"Узел {number}", secrets)
        try:
            chain, entries = graph([outbound])
            identity = hashlib.sha256(json.dumps(chain, sort_keys=True).encode()).digest()
            if identity not in seen:
                group.nodes.append(Node(name, chain, entries[0]))
                seen.add(identity)
        except (ValueError, TypeError, AttributeError) as error:
            group.nodes.append(Node(name, [], error=str(error) if type(error) is ValueError
                                    else "Некорректная цепочка outbound"))

    routing = config.get("routing") or {}
    for number, balancer in enumerate(routing.get("balancers", []), 1):
        name = label(balancer.get("tag"), f"Балансировщик {number}", secrets)
        try:
            strategy = (balancer.get("strategy") or {}).get("type", "random").lower()
            selectors = balancer["selector"]
            if (strategy not in {"random", "roundrobin"} or balancer.get("fallbackTag")
                    or not isinstance(selectors, list)
                    or not all(isinstance(prefix, str) and prefix for prefix in selectors)):
                raise ValueError("Балансировщику нужны неподдерживаемые зависимости или стратегия")
            members = [outbound for tag, outbound in tags.items()
                       if any(tag.startswith(prefix) for prefix in selectors)]
            if not members:
                raise ValueError("Нет узлов балансировщика")
            chain, entries = graph(members)
            group.nodes.append(Node(name, chain, balancer={"tag": "pool", "selector": entries,
                                                          "strategy": {"type": strategy}}))
        except (ValueError, KeyError, TypeError, AttributeError) as error:
            group.nodes.append(Node(name, [], error=str(error) if type(error) is ValueError
                                    else "Некорректный балансировщик"))
    return group


def parse(data):
    if len(data) > LIMIT:
        raise ValueError("Подписка превышает 2 МБ")
    body = data.decode("utf-8-sig").strip()
    if not body:
        raise ValueError("Пустая подписка")
    if body[0] not in "[{" and "://" not in body:
        try:
            body = decode(body).strip()
        except (ValueError, UnicodeError):
            raise ValueError("Ожидался JSON, список ссылок или Base64") from None
    if body.startswith(("{", "[")):
        try:
            decoded = json.loads(body)
        except json.JSONDecodeError:
            raise ValueError("Некорректный JSON") from None
        records = decoded if isinstance(decoded, list) else [decoded]
        if not all(isinstance(item, dict) for item in records):
            raise ValueError("JSON должен содержать объект или массив объектов")
        return [config_group(item, index) for index, item in enumerate(records, 1)]
    groups = []
    seen = set()
    for line in dict.fromkeys(body.splitlines()):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        index = len(groups) + 1
        try:
            name, outbound = parse_node(line)
            identity = json.dumps(outbound, sort_keys=True)
            if identity in seen:
                continue
            seen.add(identity)
            groups.append(config_group({"remarks": name, "outbounds": [outbound]}, index))
        except (ValueError, KeyError, TypeError, AttributeError):
            groups.append(Group(f"Конфигурация {index}",
                                [Node("Узел 1", [], error="Неподдерживаемая ссылка")]))
    return groups
