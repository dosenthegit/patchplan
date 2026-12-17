"""Local enrollment only. The installed agent is a standalone Go binary."""
import json
import ssl
from urllib import parse, request


class NoRedirect(request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def validate_server_url(url, allow_http=False):
    target = parse.urlsplit(url)
    allowed_protocol = target.scheme == "https"
    if (not allowed_protocol or not target.hostname or target.username is not None
            or target.password is not None or target.path not in ("", "/")
            or target.query or target.fragment):
        raise ValueError("Enter an HTTPS origin without a path.")
    return url.rstrip("/")


def api(config, endpoint, data):
    if not config.get("clientCert") or not config.get("clientKey") or endpoint != "enroll" or data != {"channel":"linux"} or not config["url"].startswith("https://"):
        raise ValueError("Invalid enrollment request.")
    url = config["url"].rstrip("/") + "/api/runner/enroll"
    req = request.Request(url, data=json.dumps(data).encode(), method="POST", headers={
        "Content-Type": "application/json",
        "Authorization": "Bearer " + config["token"],
    })
    handlers = [NoRedirect, request.ProxyHandler({})]
    if config.get("clientCert") or config.get("caFile"):
        context = ssl.create_default_context(cafile=config.get("caFile") or None)
        if config.get("clientCert"):
            context.load_cert_chain(config["clientCert"], config["clientKey"])
        handlers.append(request.HTTPSHandler(context=context))
    with request.build_opener(*handlers).open(req, timeout=30) as reply:
        raw = reply.read(262145)
        if len(raw) > 262144:
            raise ValueError("The server response exceeded the size limit.")
        return json.loads(raw)
