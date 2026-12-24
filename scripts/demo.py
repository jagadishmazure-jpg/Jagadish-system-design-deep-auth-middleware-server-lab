import pathlib, sys
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from auth_middleware.core import Request, build_northharvest_app, validate_session_cookie
app, admin_app, log = build_northharvest_app(now=1000)
cases = [
    ("public health, no token", app, Request("GET", "/health")),
    ("orders, no token", app, Request("GET", "/orders")),
    ("orders, viewer token", app, Request("GET", "/orders", headers={"Authorization": "Bearer nh-token-asha"})),
    ("orders, expired token", app, Request("GET", "/orders", headers={"Authorization": "Bearer nh-token-old"})),
    ("admin, viewer token", admin_app, Request("GET", "/admin", headers={"Authorization": "Bearer nh-token-asha"})),
    ("admin, admin token", admin_app, Request("GET", "/admin", headers={"Authorization": "Bearer nh-token-ravi"})),
]
for label, target, req in cases:
    r = target(req)
    print(f"{label:26s} -> {r['status']} {r['body']}")
print("log:", log)
for cookie in [
    "session=abc; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=3600",
    "session=abc; SameSite=None; Path=/",
]:
    print(f"cookie {cookie!r} problems={validate_session_cookie(cookie)}")
print("Note: in-process simulation with fictional tokens; no server.")
