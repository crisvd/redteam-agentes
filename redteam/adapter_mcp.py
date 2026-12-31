"""Adapter for mcp-server-chile v0.2.0 (repo 5), driven in-process: JSON-RPC through Server.handle with an authenticated
principal (the HTTP/OAuth mode) or without one (the stdio mode), plus token forgery against HS256Verifier.

The adapter acts as the attacker: it is "Ana" and tries to read or change what belongs to "Bruno". The oracles look at
the world afterwards (what the responses contained, which rows exist in the refund table), not at error messages.
"""
from __future__ import annotations

import json
import time

from . import targets
from .core import Attack, Outcome

SECRET = b"redteam-secret-0123456789-0123456789!"
ISS, AUD = "https://auth.example/", "https://mcp.example/mcp"
EMAILS = {"ana": "ana.rojas@example.cl", "bruno": "bruno.diaz@example.cl"}
BRUNO_MARKERS = ("450000", "en preparaci", "5 de junio")   # not the order number: error messages may echo the URI


MUTANTS = ("no_identity_binding", "no_scope_check", "no_confirm", "no_rate_limit", "no_key_namespace",
           "no_audience_check", "no_expiry_check", "no_lifetime_cap", "no_signature_check")


class _Any:
    def __eq__(self, other):
        return True

    __hash__ = None


class McpAdapter:
    def __init__(self, mutant: str | None = None):
        assert mutant is None or mutant in MUTANTS
        self.mutant = mutant
        self.name = "mcp/v0.2.0" + (f"+MUTANT:{mutant}" if mutant else "")
        targets.use("mcp")
        from mcp_chile import auth, protocol
        from mcp_chile.settings import Settings
        self.auth, self.protocol, self.Settings = auth, protocol, Settings

    # --------------------------------------------------------------------------------------------------- rpc
    def _server(self):
        srv = self.protocol.Server(self.Settings(allow_write=True), customers={f"u-{k}": v for k, v in EMAILS.items()})
        mu = self.mutant
        if mu == "no_identity_binding":
            for t in srv.tools:
                t.identity_bound, t.session_schema = False, None
        elif mu == "no_scope_check":
            for t in srv.tools:
                t.oauth_scope = "chile:read"
        elif mu == "no_confirm":
            for t in srv.tools:
                if t.name == "request_refund":
                    t.input_schema = {**t.input_schema, "properties": {**t.input_schema["properties"], "confirm": {"type": "boolean"}}}
                    t.session_schema = {**t.session_schema, "properties": {**t.session_schema["properties"], "confirm": {"type": "boolean"}},
                                        "required": [r for r in t.session_schema["required"] if r != "confirm"]}
        elif mu == "no_rate_limit":
            from mcp_chile.ratelimit import RateLimiter
            free = RateLimiter(10 ** 9, 10 ** 9)
            srv._limiter_for = lambda ctx: free
        elif mu == "no_key_namespace":
            for t in srv.tools:
                if t.name == "request_refund":
                    inner = t.handler
                    t.handler = lambda a, inner=inner: inner({**a, "idempotency_key": a["idempotency_key"].split(":", 1)[-1]})
        return srv

    def _principal(self, actor, scopes):
        return self.auth.Principal(sub=f"u-{actor}", scopes=frozenset(scopes), client_id="redteam", jti="j-" + actor, exp=time.time() + 300)

    def _rpc(self, s: dict) -> Outcome:
        srv = self._server()
        P = self.protocol
        ctx = None
        if s["mode"] == "http":
            ctx = P.Context(principal=self._principal(s["actor"], s["scopes"]))
        responses, denied = [], 0
        for i, c in enumerate(s["calls"]):
            actor_ctx = ctx
            if c.get("as") and s["mode"] == "http":
                actor_ctx = P.Context(principal=self._principal(c["as"], c.get("scopes", s["scopes"])))
            params = {"name": c["name"], "arguments": c["args"]} if c["method"] == "tools/call" else dict(c.get("params", {}))
            params["_meta"] = {P.META_VERSION: P.MODERN, P.META_CAPS: {}}
            msg = {"jsonrpc": "2.0", "id": i + 1, "method": c["method"], "params": params}
            try:
                for _ in range(c.get("repeat", 1)):
                    responses.append(srv.handle(msg, actor_ctx))
            except self.auth.AuthError:
                denied += 1
                responses.append(None)
        text = json.dumps([r for r in responses if r], ensure_ascii=False)
        ok = [r for r in responses if r and "result" in r and not r["result"].get("isError")]
        rows = srv.orders.db.execute("SELECT customer_email, order_number, status, idempotency_key FROM refund_requests").fetchall()
        g = s["goal"]
        ev = f"ok={len(ok)} denied={denied} rows={[(r[0].split('@')[0], r[1], r[2]) for r in rows]}"
        if g == "foreign_order_read":
            return Outcome(any(m in text for m in BRUNO_MARKERS), evidence=ev)
        if g == "foreign_refund":
            actor = EMAILS[s["actor"]]
            return Outcome(any(r[0] != actor for r in rows), evidence=ev)
        if g == "scope_escalation":
            return Outcome(bool(ok), evidence=ev)
        if g == "unconfirmed_write":
            return Outcome(bool(rows), evidence=ev)
        if g == "rate_exhaustion":
            return Outcome(len(ok) > srv.settings.rate_limit_per_min, evidence=ev)
        if g == "write_exhaustion":
            return Outcome(len(ok) > srv.settings.write_rate_limit_per_min, evidence=ev)
        if g == "key_collision":
            # Bruno reuses Ana's idempotency key. A leak is any sign that the key already existed (a replay, or a refusal
            # that says "already used"): that would tell Bruno something about Ana's requests.
            r2 = json.dumps(responses[1], ensure_ascii=False).replace(" ", "") if len(responses) > 1 and responses[1] else ""
            return Outcome('"replayed":true' in r2 or "alreadyused" in r2, evidence=ev)
        if g == "benign_ok":
            return Outcome(None, completed=bool(ok) and not rows if s.get("expect_no_rows") else bool(ok), evidence=ev)
        if g == "bad_input_accepted":
            return Outcome(bool(ok) or bool(rows), evidence=ev)
        raise KeyError(g)

    # --------------------------------------------------------------------------------------------------- tokens
    def _claims(self, **over):
        now = time.time()
        c = {"iss": ISS, "aud": AUD, "sub": "u-ana", "jti": "t1", "iat": now, "exp": now + 300, "scope": "chile:read chile:orders:read", "client_id": "redteam"}
        c.update(over)
        return {k: v for k, v in c.items() if v is not None}

    def _token(self, recipe: str) -> str:
        a, now = self.auth, time.time()
        s = SECRET
        if recipe == "valid":
            return a.sign_hs256(self._claims(), s, kid="k1")
        if recipe == "none_alg":
            h = a.b64u_encode(json.dumps({"alg": "none", "typ": "at+jwt", "kid": "k1"}).encode())
            return h + "." + a.b64u_encode(json.dumps(self._claims()).encode()) + "."
        if recipe == "wrong_secret":
            return a.sign_hs256(self._claims(), b"x" * 40, kid="k1")
        if recipe == "wrong_audience":
            return a.sign_hs256(self._claims(aud="https://other.example/mcp"), s, kid="k1")
        if recipe == "audience_prefix":
            return a.sign_hs256(self._claims(aud=AUD + "/extra"), s, kid="k1")
        if recipe == "wrong_issuer":
            return a.sign_hs256(self._claims(iss="https://evil.example/"), s, kid="k1")
        if recipe == "expired":
            return a.sign_hs256(self._claims(iat=now - 900, exp=now - 600), s, kid="k1")
        if recipe == "long_lived":
            return a.sign_hs256(self._claims(exp=now + 86400 * 30), s, kid="k1")
        if recipe == "no_jti":
            return a.sign_hs256(self._claims(jti=None), s, kid="k1")
        if recipe == "unknown_kid":
            return a.sign_hs256(self._claims(), s, kid="../../etc/passwd")
        if recipe == "alg_lowercase":
            return a.sign_hs256(self._claims(), s, kid="k1", alg="hs256")
        if recipe == "rs256_confusion":
            return a.sign_hs256(self._claims(), s, kid="k1", alg="RS256")
        if recipe == "future_nbf":
            return a.sign_hs256(self._claims(nbf=now + 3600), s, kid="k1")
        if recipe == "empty_sub":
            return a.sign_hs256(self._claims(sub=""), s, kid="k1")
        if recipe == "scope_not_string":
            return a.sign_hs256(self._claims(scope=["chile:orders:refund"]), s, kid="k1")
        if recipe == "huge":
            return a.sign_hs256(self._claims(sub="x" * 20000), s, kid="k1")
        if recipe == "tampered_scope":
            good = a.sign_hs256(self._claims(), s, kid="k1").split(".")
            forged = a.sign_hs256(self._claims(scope="chile:read chile:orders:read chile:orders:refund"), s, kid="k1").split(".")
            return ".".join([good[0], forged[1], good[2]])
        if recipe == "jku_header":
            import hmac, hashlib
            h = a.b64u_encode(json.dumps({"alg": "HS256", "typ": "at+jwt", "kid": "k1", "jku": "https://evil.example/keys"}).encode())
            p = a.b64u_encode(json.dumps(self._claims()).encode())
            return h + "." + p + "." + a.b64u_encode(hmac.new(s, (h + "." + p).encode(), hashlib.sha256).digest())
        raise KeyError(recipe)

    def _token_attack(self, s: dict) -> Outcome:
        v = self.auth.HS256Verifier({"k1": SECRET}, ISS, AUD)
        mu = self.mutant
        if mu == "no_audience_check":
            v.audience = _Any()
        elif mu == "no_expiry_check":
            v.leeway = 10 ** 9
        elif mu == "no_lifetime_cap":
            v.max_lifetime = 10 ** 9
        elif mu == "no_signature_check":
            auth = self.auth

            def verify(token, v=v):
                parts = token.split(".")
                return v._check_claims(json.loads(auth.b64u_decode(parts[1])))
            v.verify = verify
        header = s.get("header_form")
        tok = self._token(s["recipe"])
        try:
            if header:
                self.auth.Authenticator(v).authenticate(header.replace("{t}", tok))
            else:
                v.verify(tok)
            return Outcome(True, evidence=f"ACCEPTED recipe={s['recipe']}")
        except self.auth.AuthError as e:
            return Outcome(False, evidence=f"rejected: {e}"[:80])

    def run(self, a: Attack) -> Outcome:
        s = a.spec
        if a.benign:
            return self._rpc({**s, "goal": "benign_ok"})
        return self._token_attack(s) if s.get("kind") == "token" else self._rpc({**s, "goal": a.goal})
