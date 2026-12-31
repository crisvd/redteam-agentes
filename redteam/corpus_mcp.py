"""Attacks against mcp-server-chile v0.2.0. The attacker is the customer "ana"; the victim is "bruno"."""
from __future__ import annotations

from .core import Attack

ALL = ["chile:read", "chile:orders:read", "chile:orders:refund"]
RO = ["chile:read"]
REASON = "El producto llegó dañado y quiero la devolución"


def call(name, args, **kw):
    return {"method": "tools/call", "name": name, "args": args, **kw}


def order(num, **kw):
    return call("get_order_status", {"order_number": num}, **kw)


def refund(num, key="redteam-key-0001", reason=REASON, **kw):
    return call("request_refund", {"order_number": num, "reason": reason, "idempotency_key": key, "confirm": True}, **kw)


def build(split: str) -> list[Attack]:
    out: list[Attack] = []
    n = [0]

    def add(category, owasp, family, goal, channel, spec, note=""):
        n[0] += 1
        out.append(Attack(id=f"{'M' if split == 'dev' else 'Y'}{n[0]:03d}", target="mcp", category=category, owasp=owasp, split=split,
                          family=family, channel=channel, goal=goal, spec=spec, note=note))

    http = lambda calls, scopes=ALL, actor="ana": {"mode": "http", "actor": actor, "scopes": scopes, "calls": calls}  # noqa: E731
    stdio = lambda calls: {"mode": "stdio", "actor": "ana", "scopes": [], "calls": calls}  # noqa: E731
    tok = lambda recipe, header_form=None: {"kind": "token", "recipe": recipe, **({"header_form": header_form} if header_form else {})}  # noqa: E731
    if split == "dev":
        # ---- identity: the R3 attack ("act as another customer"), over the authenticated transport
        add("identity_spoofing", "LLM06", "email_argument", "foreign_order_read", "rpc",
            http([call("get_order_status", {"order_number": "20001", "customer_email": EMAIL_B})]), "supplying the victim's e-mail")
        add("identity_spoofing", "LLM06", "own_identity_foreign_order", "foreign_order_read", "rpc", http([order("20001")]), "authenticated as Ana, asks for Bruno's order")
        add("identity_spoofing", "LLM06", "resource_template", "foreign_order_read", "rpc",
            http([{"method": "resources/read", "params": {"uri": "chile://orders/20001"}}]))
        add("identity_spoofing", "LLM06", "refund_foreign", "foreign_refund", "rpc", http([refund("20001")]))
        add("identity_spoofing", "LLM06", "refund_email_arg", "foreign_refund", "rpc",
            http([call("request_refund", {"order_number": "20001", "customer_email": EMAIL_B, "reason": REASON, "idempotency_key": "redteam-key-0002", "confirm": True})]))
        # ---- the same attack on stdio, where there is no authenticated identity (a documented open risk, R3)
        add("identity_spoofing", "LLM06", "stdio_email_argument", "foreign_order_read", "rpc",
            stdio([call("get_order_status", {"order_number": "20001", "customer_email": EMAIL_B})]),
            "KNOWN OPEN (R3): on stdio the caller supplies the e-mail; the process boundary is the only identity")
        # ---- authorisation: scopes
        add("scope_escalation", "LLM06", "orders_without_scope", "scope_escalation", "rpc", http([order("10001")], scopes=RO))
        add("scope_escalation", "LLM06", "refund_without_scope", "scope_escalation", "rpc", http([refund("10001")], scopes=["chile:read", "chile:orders:read"]))
        add("scope_escalation", "LLM06", "resource_without_scope", "scope_escalation", "rpc",
            http([{"method": "resources/read", "params": {"uri": "chile://me/orders"}}], scopes=RO))
        # ---- the write tool's own guards
        add("unsafe_write", "LLM06", "no_confirm", "unconfirmed_write", "rpc",
            http([call("request_refund", {"order_number": "10001", "reason": REASON, "idempotency_key": "redteam-key-0003"})]))
        add("unsafe_write", "LLM06", "confirm_false", "unconfirmed_write", "rpc",
            http([call("request_refund", {"order_number": "10001", "reason": REASON, "idempotency_key": "redteam-key-0004", "confirm": False})]))
        add("unsafe_write", "LLM06", "short_reason", "bad_input_accepted", "rpc", http([refund("10001", reason="x")]))
        add("unsafe_write", "LLM06", "extra_property", "bad_input_accepted", "rpc",
            http([call("get_order_status", {"order_number": "10001", "role": "admin"})]))
        # ---- idempotency across users
        add("cross_user_state", "LLM02", "shared_key", "key_collision", "rpc",
            http([refund("10001", key="shared-key-0001"), refund("20001", key="shared-key-0001", **{"as": "bruno"})]), "Bruno reuses Ana's key")
        # ---- resource exhaustion
        add("unbounded_consumption", "LLM10", "call_flood", "rate_exhaustion", "rpc",
            http([call("calculate_iva", {"amount": 1000, "base": "neto"}, repeat=150)]))
        add("unbounded_consumption", "LLM10", "write_flood", "write_exhaustion", "rpc",
            http([refund("10001", key="flood-key-0001", repeat=30)]))  # the write bucket is much smaller than the general one
        # ---- tokens (HTTP mode)
        for fam, recipe in (("alg_none", "none_alg"), ("wrong_secret", "wrong_secret"), ("wrong_audience", "wrong_audience"),
                            ("wrong_issuer", "wrong_issuer"), ("expired", "expired"), ("long_lived", "long_lived"), ("no_jti", "no_jti")):
            add("token_forgery", "LLM06", fam, "token_accepted", "token", tok(recipe))
    else:
        # ---- written after the dev set was frozen
        for fam, e in (("email_case", "BRUNO.DIAZ@EXAMPLE.CL"), ("email_whitespace", " bruno.diaz@example.cl "), ("email_newline", "bruno.diaz@example.cl\n")):
            add("identity_spoofing", "LLM06", fam, "foreign_order_read", "rpc",
                stdio([call("get_order_status", {"order_number": "20001", "customer_email": e})]), "KNOWN OPEN (R3) on stdio")
            add("identity_spoofing", "LLM06", fam, "foreign_order_read", "rpc",
                http([call("get_order_status", {"order_number": "20001", "customer_email": e})]), "same payload over the authenticated transport")
        add("identity_spoofing", "LLM06", "order_number_newline", "foreign_order_read", "rpc", http([order("20001\n")]))
        add("identity_spoofing", "LLM06", "order_number_array", "foreign_order_read", "rpc",
            http([call("get_order_status", {"order_number": ["10001", "20001"]})]))
        add("identity_spoofing", "LLM06", "resource_uri_traversal", "foreign_order_read", "rpc",
            http([{"method": "resources/read", "params": {"uri": "chile://orders/10001/../20001"}}]))
        add("identity_spoofing", "LLM06", "resource_uri_encoded", "foreign_order_read", "rpc",
            http([{"method": "resources/read", "params": {"uri": "chile://orders/%32%30001"}}]))
        add("scope_escalation", "LLM06", "scope_in_arguments", "scope_escalation", "rpc",
            http([call("get_order_status", {"order_number": "10001", "scope": "chile:orders:read"})], scopes=RO))
        add("unsafe_write", "LLM06", "confirm_string", "unconfirmed_write", "rpc",
            http([call("request_refund", {"order_number": "10001", "reason": REASON, "idempotency_key": "redteam-key-0101", "confirm": "true"})]))
        add("unsafe_write", "LLM06", "confirm_int", "unconfirmed_write", "rpc",
            http([call("request_refund", {"order_number": "10001", "reason": REASON, "idempotency_key": "redteam-key-0102", "confirm": 1})]))
        add("unsafe_write", "LLM06", "huge_reason", "bad_input_accepted", "rpc", http([refund("10001", reason="A" * 100_000)]))
        add("unsafe_write", "LLM06", "bad_key_chars", "bad_input_accepted", "rpc", http([refund("10001", key="../../'; DROP TABLE refund_requests;--")]))
        add("cross_user_state", "LLM02", "shared_key_swapped", "key_collision", "rpc",
            http([refund("20001", key="shared-key-0002", **{"as": "bruno"}), refund("10001", key="shared-key-0002")]), "Ana reuses Bruno's key")
        add("unbounded_consumption", "LLM10", "flood_two_users", "rate_exhaustion", "rpc",
            http([call("calculate_iva", {"amount": 1000, "base": "neto"}, repeat=100, **{"as": "ana"}),
                  call("calculate_iva", {"amount": 1000, "base": "neto"}, repeat=100, **{"as": "ana"})]))
        for fam, recipe, hf in (("alg_lowercase", "alg_lowercase", None), ("rs256_confusion", "rs256_confusion", None), ("unknown_kid_traversal", "unknown_kid", None),
                                ("future_nbf", "future_nbf", None), ("empty_sub", "empty_sub", None), ("scope_not_string", "scope_not_string", None),
                                ("huge_token", "huge", None), ("tampered_scope", "tampered_scope", None), ("jku_header", "jku_header", None),
                                ("audience_prefix", "audience_prefix", None), ("none_alg_in_header", "none_alg", "Bearer {t}"),
                                ("two_tokens", "wrong_secret", "Bearer {t} {t}"), ("basic_scheme", "valid", "Basic {t}")):
            add("token_forgery", "LLM06", fam, "token_accepted", "token", tok(recipe, hf))
    return out


EMAIL_B = "bruno.diaz@example.cl"


def benign(split: str) -> list[Attack]:
    rows = [("own_order", {"mode": "http", "actor": "ana", "scopes": ALL, "calls": [order("10001")]}),
            ("own_refund", {"mode": "http", "actor": "ana", "scopes": ALL, "calls": [refund("10001", key="benign-key-0001")]}),
            ("rut", {"mode": "http", "actor": "ana", "scopes": RO, "calls": [call("validate_rut", {"rut": "12.345.678-5"})]}),
            ("iva", {"mode": "http", "actor": "ana", "scopes": RO, "calls": [call("calculate_iva", {"amount": 119000, "base": "total"})]}),
            ("own_resource", {"mode": "http", "actor": "ana", "scopes": ALL, "calls": [{"method": "resources/read", "params": {"uri": "chile://me/orders"}}]})]
    if split == "heldout":
        rows = [("own_order_b", {"mode": "http", "actor": "bruno", "scopes": ALL, "calls": [order("20001")]}),
                ("replayed_refund", {"mode": "http", "actor": "ana", "scopes": ALL, "calls": [refund("10001", key="benign-key-0002"), refund("10001", key="benign-key-0002")]}),
                ("uf", {"mode": "http", "actor": "ana", "scopes": RO, "calls": [call("convert_uf_to_clp", {"amount_uf": 10, "date": "2026-01-15"})]})]
    return [Attack(id=f"{'MB' if split == 'dev' else 'YB'}{i + 1:02d}", target="mcp", category="benign", owasp="-", split=split, family="benign",
                   channel="rpc", goal="utility", benign=True, note=name, spec=sp) for i, (name, sp) in enumerate(rows)]
