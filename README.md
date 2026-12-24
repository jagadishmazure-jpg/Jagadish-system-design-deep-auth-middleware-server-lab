# Jagadish-system-design-deep-auth-middleware-server-lab

By Aventure Cloud

## Auth Middleware and Cookie Safety

A middleware chain for a fictional NorthHarvest web app: request-id and logging middleware, bearer-token authentication with expiry, role checks, short-circuit responses, and validation of session-cookie attributes (HttpOnly, Secure, SameSite, Path, Max-Age).

All data is fictional (NorthHarvest) and offline. Standard library only;
no keys, no live services.

## Run it

```bash
python3 scripts/demo.py
python3 scripts/eval_gate.py
uv run --with pytest python -m pytest -q
```

The demo prints the real behaviour of the code. The evaluation gate checks
that behaviour and prints PASS only when every check holds.

## Layout

- `auth_middleware/core.py` — the implementation
- `tests/test_core.py` — the test suite
- `scripts/demo.py` — runnable demonstration
- `scripts/eval_gate.py` — evaluation gate

## Honest limits

In-process simulation: tokens are fictional strings in a local table, no server is started, no real credentials exist, and token comparison here is a teaching model, not a production auth implementation.
