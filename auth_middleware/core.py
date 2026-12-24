"""Middleware chain, token auth, role checks, cookie validation.

Fictional NorthHarvest app, in-process only, standard library only.
"""
import hmac


class Request:
    def __init__(self, method, path, headers=None, cookies=None):
        self.method = method
        self.path = path
        self.headers = {k.lower(): v for k, v in (headers or {}).items()}
        self.cookies = cookies or {}
        self.context = {}


def response(status, body, headers=None):
    return {"status": status, "body": body, "headers": headers or {}}


def build_chain(middlewares, handler):
    """Compose middlewares around a handler; first middleware runs first."""
    def run(request):
        def call(index, req):
            if index == len(middlewares):
                return handler(req)
            return middlewares[index](req, lambda r: call(index + 1, r))
        return call(0, request)
    return run


def request_id_middleware(request, nxt):
    request.context["request_id"] = request.headers.get("x-request-id", "req-local-1")
    result = nxt(request)
    result["headers"]["X-Request-Id"] = request.context["request_id"]
    return result


def logging_middleware(log):
    def middleware(request, nxt):
        log.append(f"start {request.method} {request.path}")
        result = nxt(request)
        log.append(f"done {request.method} {request.path} -> {result['status']}")
        return result
    return middleware


class TokenStore:
    """Fictional token table: token -> (user, roles, expires_at)."""

    def __init__(self):
        self._tokens = {}

    def issue(self, token, user, roles, expires_at):
        self._tokens[token] = (user, frozenset(roles), expires_at)

    def lookup(self, token, now):
        for stored, (user, roles, expires_at) in self._tokens.items():
            if hmac.compare_digest(stored, token):
                if now >= expires_at:
                    return None, "token expired"
                return {"user": user, "roles": roles}, None
        return None, "unknown token"


def auth_middleware(store, now, public_paths=frozenset({"/health"})):
    def middleware(request, nxt):
        if request.path in public_paths:
            return nxt(request)
        header = request.headers.get("authorization", "")
        if not header.startswith("Bearer "):
            return response(401, {"error": "missing bearer token"},
                            {"WWW-Authenticate": "Bearer"})
        identity, error = store.lookup(header[len("Bearer "):], now)
        if identity is None:
            return response(401, {"error": error},
                            {"WWW-Authenticate": "Bearer"})
        request.context["identity"] = identity
        return nxt(request)
    return middleware


def require_role(role):
    def middleware(request, nxt):
        identity = request.context.get("identity")
        if identity is None:
            return response(401, {"error": "not authenticated"})
        if role not in identity["roles"]:
            return response(403, {"error": f"role {role} required"})
        return nxt(request)
    return middleware


def parse_cookie_header(header):
    cookies = {}
    for part in header.split(";"):
        part = part.strip()
        if "=" in part:
            name, value = part.split("=", 1)
            cookies[name.strip()] = value.strip()
    return cookies


def validate_session_cookie(set_cookie, require_secure=True):
    """Check Set-Cookie attributes; return a list of problems (empty = ok)."""
    parts = [p.strip() for p in set_cookie.split(";") if p.strip()]
    if not parts or "=" not in parts[0]:
        return ["missing cookie name=value"]
    attrs = {}
    flags = set()
    for part in parts[1:]:
        if "=" in part:
            k, v = part.split("=", 1)
            attrs[k.strip().lower()] = v.strip()
        else:
            flags.add(part.lower())
    problems = []
    if "httponly" not in flags:
        problems.append("missing HttpOnly")
    if require_secure and "secure" not in flags:
        problems.append("missing Secure")
    same_site = attrs.get("samesite", "").lower()
    if same_site not in ("lax", "strict", "none"):
        problems.append("missing or invalid SameSite")
    if same_site == "none" and "secure" not in flags:
        problems.append("SameSite=None requires Secure")
    if "path" not in attrs:
        problems.append("missing Path")
    if "max-age" in attrs:
        try:
            if int(attrs["max-age"]) <= 0:
                problems.append("Max-Age must be positive")
        except ValueError:
            problems.append("Max-Age must be an integer")
    return problems


def build_northharvest_app(now=1000):
    store = TokenStore()
    store.issue("nh-token-asha", "asha", {"viewer"}, expires_at=2000)
    store.issue("nh-token-ravi", "ravi", {"viewer", "admin"}, expires_at=2000)
    store.issue("nh-token-old", "old-user", {"viewer"}, expires_at=500)
    log = []

    def handler(request):
        identity = request.context.get("identity", {})
        return response(200, {"path": request.path,
                              "user": identity.get("user", "public")})

    app = build_chain(
        [request_id_middleware, logging_middleware(log),
         auth_middleware(store, now=now)],
        handler)
    admin_app = build_chain(
        [request_id_middleware, auth_middleware(store, now=now),
         require_role("admin")],
        handler)
    return app, admin_app, log
