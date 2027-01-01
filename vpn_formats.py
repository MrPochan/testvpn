"""Parsing share links without contacting their endpoints."""

import base64
import json
from urllib.parse import parse_qsl, unquote, urlsplit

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


