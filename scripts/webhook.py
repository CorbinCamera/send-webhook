"""Read one UTF-8 JSON request from stdin and write one JSON result."""

import base64
import hashlib
import hmac
import http.client
import json
import sys
import time
import unicodedata
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qsl, urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from webhook_store import Secrets, WebhookError, alias_file, read_record, save, store_directory


FEISHU = {"open.feishu.cn", "open.larksuite.com"}
DINGTALK = "oapi.dingtalk.com"
CHAT_ROBOTS = {DINGTALK, "qyapi.weixin.qq.com"}


def endpoint(url, secret):
    if not isinstance(url, str) or any(c.isspace() or ord(c) < 32 for c in url):
        raise WebhookError("invalid_url")
    try:
        parts = urlsplit(url)
        host = parts.hostname
        _ = parts.port  # Also validate any explicit port during registration.
    except ValueError:
        raise WebhookError("invalid_url") from None
    if parts.scheme not in ("https", "http") or not host or parts.fragment:
        raise WebhookError("invalid_url")
    if secret is not None and (
        host != DINGTALK or parts.scheme != "https" or
        not isinstance(secret, str) or not secret.strip()
    ):
        raise WebhookError("invalid_signing_configuration")
    return parts


def delivery_url(parts, secret):
    if not secret:
        return parts.geturl()
    timestamp = str(time.time_ns() // 1_000_000)
    digest = hmac.new(secret.encode(), f"{timestamp}\n{secret}".encode(), hashlib.sha256)
    query = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True)
             if k.lower() not in ("sign", "timestamp")]
    query.extend([("timestamp", timestamp), ("sign", base64.b64encode(digest.digest()).decode())])
    return parts._replace(query=urlencode(query)).geturl()


def message_body(host, data):
    if ("payload" in data) == ("text" in data):
        raise WebhookError("provide_text_or_payload")
    if "payload" in data:
        if not isinstance(data["payload"], dict):
            raise WebhookError("invalid_payload")
        return data["payload"]
    text = data["text"]
    if not isinstance(text, str) or not text.strip():
        raise WebhookError("empty_message")
    if host in FEISHU:
        return {"msg_type": "text", "content": {"text": text}}
    if host in CHAT_ROBOTS:
        return {"msgtype": "text", "text": {"content": text}}
    if host in ("discord.com", "discordapp.com"):
        return {"content": text}
    return {"text": text}


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def send(parts, secret, data):
    host = parts.hostname
    body = json.dumps(message_body(host, data), ensure_ascii=False, allow_nan=False).encode()
    request = Request(delivery_url(parts, secret), data=body,
                      headers={"Content-Type": "application/json; charset=utf-8"}, method="POST")
    try:
        with build_opener(NoRedirect()).open(request, timeout=15) as response:
            status = response.status
            if host in FEISHU or host in CHAT_ROBOTS:
                reply = json.loads(response.read(65537))
                if not isinstance(reply, dict):
                    return {"status": "delivery_unknown", "http": status}
                code = reply.get("errcode") if host in CHAT_ROBOTS else reply.get("code")
                if code is None and host in FEISHU:
                    code = reply.get("StatusCode")
                if not str(code).removeprefix("-").isdecimal():
                    return {"status": "delivery_unknown", "http": status}
                if int(code) != 0:
                    return {"status": "provider_error", "http": status, "code": code}
        return {"status": "accepted", "http": status}
    except HTTPError as exc:
        exc.close()
        return {"status": "http_error", "http": exc.code}
    except (URLError, OSError, http.client.HTTPException, ValueError):
        return {"status": "delivery_unknown"}


def execute(data):
    if not isinstance(data, dict):
        raise WebhookError("invalid_json")
    action = data.get("action")
    directory = store_directory()
    if action == "list":
        names = sorted(read_record(path)["alias"] for path in directory.glob("*.json"))
        return {"status": "listed", "aliases": names}
    if action not in ("save", "send"):
        raise WebhookError("invalid_action")
    name = data.get("alias")
    if not isinstance(name, str) or not name.strip() or "\0" in name:
        raise WebhookError("invalid_alias")
    name = unicodedata.normalize("NFC", name.strip())
    path = alias_file(directory, name)
    if action == "save":
        url, secret = data.get("url"), data.get("secret")
        endpoint(url, secret)
        return save(path, name, url, secret)
    if not path.is_file():
        raise WebhookError("unknown_alias")
    record = read_record(path)
    secrets = Secrets(directory)
    url = secrets.reveal(record["endpoint"])
    secret = secrets.reveal(record["secret"]) if "secret" in record else None
    return send(endpoint(url, secret), secret, data)


def main():
    try:
        data = json.loads(sys.stdin.buffer.read().decode("utf-8-sig"))
    except (ValueError, RecursionError):
        result = {"status": "invalid_json"}
    else:
        try:
            result = execute(data)
        except WebhookError as exc:
            result = {"status": str(exc)}
        except Exception:
            # Storage and network exceptions may include credentials or the URL.
            result = {"status": "local_error"}
    print(json.dumps(result))
    return 0 if result["status"] in ("saved", "listed", "accepted") else 1


if __name__ == "__main__":
    sys.exit(main())
