import re

HTTP_RE = re.compile(r"^(https?)://", re.IGNORECASE | re.ASCII)
SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:", re.ASCII)
WWW_RE = re.compile(r"^www\.", re.IGNORECASE | re.ASCII)


def scheme_group(u):
    match = HTTP_RE.match(u)
    if match:
        return "https" if match.group(1).lower() == "https" else "http"
    if u.startswith("//"):
        return "network_path"
    return "other" if SCHEME_RE.match(u) else "none"


def N(u):
    group = scheme_group(u)
    if group in ("network_path", "other"):
        return u
    rest = u[HTTP_RE.match(u).end():] if group in ("https", "http") else u
    return WWW_RE.sub("", rest, count=1)
