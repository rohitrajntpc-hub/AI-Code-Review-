import re

CAMEL_BOUNDARY = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")
NAME_PARTS = re.compile(r"[A-Za-z]+")
PAIRS = {
    ("api", "key"), ("api", "secret"), ("api", "token"), ("client", "secret"), ("secret", "key"),
    ("access", "token"), ("auth", "token"), ("refresh", "token"), ("private", "key"),
    ("signing", "key"),
}
COMPACT = {"apikey", "apisecret", "apitoken", "clientsecret", "secretkey", "accesstoken", "authtoken",
           "refreshtoken", "privatekey", "signingkey"}
PLACEHOLDER = {"", "password", "redacted", "placeholder", "changeme", "your_api_key"}


def sensitive(name: str) -> bool:
    parts = [part.lower() for part in NAME_PARTS.findall(CAMEL_BOUNDARY.sub(" ", name))]
    if not parts or parts[-1] in {"length", "name", "count", "hint", "label", "format", "version"}:
        return False
    return (
        bool(set(parts) & (COMPACT | {"password", "passwd"}))
        or any(pair in PAIRS for pair in zip(parts, parts[1:]))
        or parts[-1] == "secret"
    )
