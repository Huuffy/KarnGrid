"""identity service (port 8001): login, MFA, sessions, refresh rotation, step-up, JWKS, users, WS tickets.

Run: .venv/Scripts/python -m uvicorn identity.main:build_app --factory --host 127.0.0.1 --port 8001
"""
from __future__ import annotations

import json

import structlog
import secrets
import time
from typing import Any

from fastapi import Body, Depends, HTTPException, Query as Q, Request, Response
from fastapi.responses import JSONResponse

from karna_common import rbac
from karna_common.app import create_app
from karna_common.audit import AuditLog
from karna_common.auth import JWKSVerifier, Principal, public, require, set_verifier
from karna_common.oltp import Oltp
from karna_common.settings import get_settings
from karna_contracts import (AuthConfig, DemoAccount, LoginOk, LoginRequest, MfaRequest, MfaRequired,
                             RefreshRequest, StepUpRequest, TokenPair, UserOut)
from karna_contracts.common import Strict
from karna_security import fieldcrypto, passwords, tokens

from .domain import AuthError, AuthService, Issued
from .repo import IdentityRepo

RT_COOKIE = "__Secure-krn_rt"
CSRF_COOKIE = "krn_csrf"


class NewUser(Strict):
    username: str
    display_name: str
    group: str
    scope_level: str
    scope_code: str
    scope_region: str | None = None
    password: str


log = structlog.get_logger("identity")


def build_app(oltp: Oltp | None = None, keys: tokens.KeyStore | None = None) -> Any:
    s = get_settings()
    if s.is_prod and s.demo_accounts_enabled:
        raise RuntimeError("refusing to boot: demo accounts enabled in prod")
    oltp = oltp or Oltp()
    keys = keys or tokens.KeyStore(s.keys_dir / "jwt")
    repo = IdentityRepo(oltp)
    audit = AuditLog(oltp, "identity")
    svc = AuthService(repo, keys, audit, fieldcrypto.FieldCrypto.from_dir(s.keys_dir))
    set_verifier(JWKSVerifier(keys.jwks))  # identity verifies its own tokens locally
    cookie_path = s.rt_cookie_path

    app = create_app("identity", ready_checks={"oltp": lambda: oltp.con().execute("SELECT 1").fetchone() is not None})
    app.state.auth = svc

    def ip_of(request: Request) -> str:
        peer = request.client.host if request.client else "?"
        xff = request.headers.get("x-forwarded-for")
        return xff.split(",")[0].strip() if xff and peer in ("127.0.0.1", "::1") else peer

    def is_native(request: Request) -> bool:
        return request.headers.get("x-client", "").lower() == "native"

    def fail(e: AuthError) -> HTTPException:
        return HTTPException(e.status, detail=e.code)

    def issue_response(request: Request, response: Response, iss: Issued) -> dict[str, Any]:
        body: dict[str, Any] = {"access_token": iss.access_token, "token_type": "Bearer", "expires_in": iss.expires_in}
        if is_native(request):
            body["refresh_token"] = iss.refresh_token
        else:
            response.set_cookie(RT_COOKIE, iss.refresh_token, httponly=True, secure=True, samesite="strict",
                                path=cookie_path, max_age=7 * 86400)
            response.set_cookie(CSRF_COOKIE, secrets.token_urlsafe(24), httponly=False, secure=True,
                                samesite="strict", path="/", max_age=7 * 86400)
            purge_stale(response)
        return body

    def rt_cookie(request: Request) -> str | None:
        """The refresh cookie at our path. A browser that kept a copy from an older build (another path) sends both;
        it lists the longer, more specific path first, while a dict keeps the last one, which would be the stale
        token. Take the first copy instead."""
        for part in (request.headers.get("cookie") or "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == RT_COOKIE and v:
                return v
        return None

    def purge_stale(response: Response) -> None:
        for p in s.rt_cookie_stale_paths:
            if p != cookie_path:
                response.delete_cookie(RT_COOKIE, path=p, secure=True, httponly=True, samesite="strict")

    def check_csrf(request: Request) -> None:
        origin = request.headers.get("origin")
        if not origin or origin not in s.allowed_origins:
            raise HTTPException(403, detail="bad_origin")
        header = request.headers.get("x-csrf-token")
        copies = [v for k, _, v in (part.strip().partition("=") for part in (request.headers.get("cookie") or "").split(";"))
                  if k == CSRF_COOKIE and v]   # an old copy at another path may be sent too: any matching copy is fine
        if not header or not any(passwords.constant_time_equals(c, header) for c in copies):
            raise HTTPException(403, detail="csrf")

    # ---------------- public ----------------
    @app.get("/.well-known/jwks.json", dependencies=[Depends(public("JWKS for token verification"))])
    def jwks() -> dict[str, Any]:
        return keys.jwks()

    @app.get("/auth/config", response_model=AuthConfig, dependencies=[Depends(public("login page config"))])
    def config() -> AuthConfig:
        return AuthConfig(env=s.env, demo_accounts_enabled=s.demo_accounts_enabled)

    if s.demo_accounts_enabled:
        @app.get("/auth/demo-accounts", response_model=list[DemoAccount],
                 dependencies=[Depends(public("demo picker; only registered when the demo flag is on"))])
        def demo_accounts() -> list[DemoAccount]:
            return [DemoAccount(username=u["username"], display_name=u["display_name"], group=u["grp"],
                                scope_level=u["scope_level"], scope_code=u["scope_code"], region=u["scope_region"],
                                password=u["password"], mfa_required=bool(u["mfa_secret_enc"]),
                                totp_uri=u["totp_uri"]) for u in repo.demo_cards()]

    @app.post("/auth/login", response_model=LoginOk | MfaRequired,
              dependencies=[Depends(public("password login"))])
    def login(body: LoginRequest, request: Request, response: Response) -> Any:
        meta = {"user_agent": request.headers.get("user-agent"), "device_id": request.headers.get("x-device-id")}
        try:
            r = svc.login(body.username, body.password, ip=ip_of(request),
                          client="native" if is_native(request) else "web", meta=meta)
        except AuthError as e:
            raise fail(e) from None
        if isinstance(r, str):
            return MfaRequired(mfa_token=r)
        return LoginOk(**issue_response(request, response, r), user=UserOut(**r.user))

    @app.post("/auth/mfa", response_model=LoginOk, dependencies=[Depends(public("second factor"))])
    def mfa(body: MfaRequest, request: Request, response: Response) -> Any:
        meta = {"user_agent": request.headers.get("user-agent"), "device_id": request.headers.get("x-device-id")}
        try:
            r = svc.mfa(body.mfa_token, body.code, ip=ip_of(request), meta=meta)
        except AuthError as e:
            raise fail(e) from None
        return LoginOk(**issue_response(request, response, r), user=UserOut(**r.user))

    @app.post("/auth/refresh", response_model=TokenPair,
              dependencies=[Depends(public("authenticated by the refresh token itself"))])
    def refresh(request: Request, response: Response, body: RefreshRequest | None = Body(default=None)) -> Any:
        diag = {"rt_copies": (request.headers.get("cookie") or "").count(RT_COOKIE + "="), "has_csrf_cookie": CSRF_COOKIE in request.cookies,
                "has_csrf_header": bool(request.headers.get("x-csrf-token")), "cookie_names": sorted(request.cookies)[:8],
                "origin": request.headers.get("origin"), "ua": (request.headers.get("user-agent") or "")[:60]}
        if is_native(request):
            rt = body.refresh_token if body else None
        else:
            try:
                check_csrf(request)
            except Exception:
                log.warning("refresh_refused", reason="csrf", **diag)
                raise
            rt = rt_cookie(request)
        if not rt:
            log.warning("refresh_refused", reason="no_refresh_cookie", **diag)
            raise HTTPException(401, detail="invalid_refresh")
        try:
            r = svc.refresh(rt, ip=ip_of(request))
        except AuthError as e:
            log.warning("refresh_refused", reason=e.code, **diag)
            if not is_native(request):
                response.delete_cookie(RT_COOKIE, path=cookie_path)
                purge_stale(response)
            raise fail(e) from None
        return TokenPair(**issue_response(request, response, r))

    @app.post("/auth/logout", status_code=204, dependencies=[Depends(public("ends the refresh-token session"))])
    def logout(request: Request, response: Response, body: RefreshRequest | None = Body(default=None)) -> Response:
        if is_native(request):
            rt = body.refresh_token if body else None
        else:
            check_csrf(request)
            rt = rt_cookie(request)
        svc.logout(rt, None)
        r = Response(status_code=204)
        r.delete_cookie(RT_COOKIE, path=cookie_path)
        r.delete_cookie(CSRF_COOKIE, path="/")
        return r

    @app.post("/auth/ws-ticket/redeem", dependencies=[Depends(public("one-time ticket is the credential"))])
    def redeem(ticket: str = Body(embed=True, max_length=128)) -> dict[str, Any]:
        try:
            return svc.redeem_ws_ticket(ticket)
        except AuthError as e:
            raise fail(e) from None

    # ---------------- authenticated ----------------
    @app.get("/auth/me", response_model=UserOut)
    def me(p: Principal = Depends(require("profile:read"))) -> UserOut:
        u = repo.user(p.username)
        if not u or not svc.session_active(p.session_id):
            raise HTTPException(401, detail="session_expired")
        return UserOut(**svc.user_out(u))

    @app.post("/auth/step-up", response_model=TokenPair)
    def step_up(body: StepUpRequest, request: Request, p: Principal = Depends(require("profile:read"))) -> TokenPair:
        try:
            r = svc.step_up(p.username, p.session_id, code=body.code, password=body.password, ip=ip_of(request))
        except AuthError as e:
            raise fail(e) from None
        return TokenPair(access_token=r.access_token, expires_in=r.expires_in)

    @app.get("/auth/sessions")
    def sessions(p: Principal = Depends(require("profile:read"))) -> list[dict[str, Any]]:
        rows = repo.c.execute("SELECT sid, created_at, last_seen, client, user_agent, ip, revoked_at, revoked_reason "
                              "FROM id_session WHERE username=? ORDER BY created_at DESC LIMIT 50", (p.username,))
        return [dict(r) | {"current": r["sid"] == p.session_id} for r in rows]

    @app.delete("/auth/sessions/{sid}", status_code=204)
    def revoke_session(sid: str, p: Principal = Depends(require("profile:read"))) -> Response:
        sess = repo.session(sid)
        if not sess or sess["username"] != p.username:
            raise HTTPException(404, detail="not_found")  # never reveal other users' sessions
        svc.logout(None, sid, actor=p.username)
        return Response(status_code=204)

    @app.post("/auth/ws-ticket")
    def ws_ticket(p: Principal = Depends(require("profile:read"))) -> dict[str, Any]:
        return {"ticket": svc.ws_ticket(p.claims), "expires_in": 30}

    @app.get("/users")
    def list_users(p: Principal = Depends(require("security:read"))) -> list[dict[str, Any]]:
        return [{k: u[k] for k in ("username", "display_name", "grp", "scope_level", "scope_code", "scope_region",
                                   "is_demo", "disabled")} for u in repo.users()]

    @app.post("/users", status_code=201)
    def create_user(body: NewUser, p: Principal = Depends(require("user:manage"))) -> dict[str, Any]:
        if p.is_demo:
            raise HTTPException(403, detail="demo_readonly")
        if body.group not in ("admin", "act", "field", "audit"):
            raise HTTPException(422, detail="unknown_group")
        if not set(rbac.permissions_for(body.group)) <= p.permissions:
            raise HTTPException(403, detail="cannot_grant_beyond_own_permissions")
        if not p.sees_area(body.scope_code, body.scope_region) and p.scope.level != "national":
            raise HTTPException(403, detail="cannot_grant_beyond_own_scope")
        if p.scope.level != "national" and body.scope_level == "national":
            raise HTTPException(403, detail="cannot_grant_beyond_own_scope")
        if v := passwords.policy_violations(body.password, has_mfa=False, username=body.username):
            raise HTTPException(422, detail={"password": v})
        if repo.user(body.username.lower()):
            raise HTTPException(409, detail="exists")
        repo.upsert_user({"username": body.username.lower(), "display_name": body.display_name, "grp": body.group,
                          "scope_level": body.scope_level, "scope_code": body.scope_code,
                          "scope_region": body.scope_region, "pw_hash": passwords.hash_password(body.password),
                          "is_demo": 0, "disabled": 0, "created_by": p.username, "created_at": time.time()})
        audit.append(p.username, "PRIV_CHANGE", target=body.username.lower(),
                     detail={"group": body.group, "scope": [body.scope_level, body.scope_code]})
        return {"username": body.username.lower()}

    @app.get("/security-events")
    def security_events(limit: int = 100, p: Principal = Depends(require("security:read"))) -> list[dict[str, Any]]:
        return audit.recent(min(limit, 500), ["LOGIN_OK", "LOGIN_FAIL", "LOGIN_THROTTLED", "LOCKOUT", "MFA_FAIL",
                                              "REFRESH_REUSE", "STEP_UP", "PRIV_CHANGE", "LOGOUT", "AUTHZ_DENY"])

    @app.get("/audit/verify")
    def audit_verify(p: Principal = Depends(require("audit:read"))) -> dict[str, Any]:
        ok, broken = audit.verify()
        return {"ok": ok, "first_broken_seq": broken, "checkpoint": audit.checkpoint()}

    # ---------------- audit trail (who did what, for every service; the shared hash-chained log)
    import re as _re

    def _national(p: Principal) -> None:
        if p.scope.level.value != "national":   # the trail spans every area: national auditors / administrators only
            raise HTTPException(403, detail="audit_trail_is_national")

    @app.get("/audit/events")
    def audit_events(actor: str | None = None, action: str | None = Q(None, max_length=60), service: str | None = None,
                     target: str | None = Q(None, max_length=80), q: str | None = Q(None, max_length=80),
                     outcome: str | None = None, since: float | None = None, until: float | None = None,
                     people: bool = False, limit: int = Q(100, ge=1, le=500), offset: int = Q(0, ge=0),
                     p: Principal = Depends(require("audit:read"))) -> dict[str, Any]:
        _national(p)
        return audit.search(actor=actor, action=action, service=service, target=target, q=q, outcome=outcome,
                            since=since, until=until, limit=limit, offset=offset, people_only=people)

    @app.get("/audit/facets")
    def audit_facets(p: Principal = Depends(require("audit:read"))) -> dict[str, Any]:
        _national(p)
        return audit.facets()

    LINK = _re.compile(r"\b((?:INC|ISO|AL|CX|WO|ST|RBJ|PR)-[A-Za-z0-9-]{6,40})\b")

    @app.get("/audit/trail/{key}")
    def audit_trail(key: str, p: Principal = Depends(require("audit:read"))) -> dict[str, Any]:
        """Everything that happened to one object (alert, incident, isolation, work order, device, run), oldest first,
        plus the objects it led to (one hop: an alert's incident, an incident's isolation)."""
        _national(p)
        if not _re.fullmatch(r"[A-Za-z0-9:_.\-]{3,80}", key):
            raise HTTPException(422, detail="bad key")
        first = audit.search(q=key, limit=500, ascending=True)["items"]
        linked: list[str] = []
        for e in first:
            for m in LINK.findall(f"{e.get('target') or ''} {json.dumps(e['detail'])}"):
                if m != key and m not in linked:
                    linked.append(m)
        seen = {e["seq"] for e in first}
        items = [e | {"via": key} for e in first]
        for e in audit.mentioning(linked[:10]):          # one scan for every linked object
            if e["seq"] not in seen:
                seen.add(e["seq"])
                blob = f"{e.get('target') or ''} {json.dumps(e['detail'])}"
                items.append(e | {"via": next((k for k in linked[:10] if k in blob), None)})
        items.sort(key=lambda e: e["seq"])
        return {"key": key, "linked": linked[:10], "items": items, "checkpoint": audit.checkpoint()}

    @app.get("/audit/export.csv")
    def audit_export(actor: str | None = None, action: str | None = Q(None, max_length=60), service: str | None = None,
                     target: str | None = Q(None, max_length=80), q: str | None = Q(None, max_length=80),
                     since: float | None = None, until: float | None = None,
                     p: Principal = Depends(require("audit:export"))) -> Response:
        _national(p)
        rows = audit.search(actor=actor, action=action, service=service, target=target, q=q, since=since, until=until,
                            limit=50000)["items"]
        import csv
        import io
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["seq", "ts_utc", "service", "actor", "action", "target", "outcome", "detail", "hash", "prev_hash"])
        from datetime import datetime, timezone
        for r in rows:
            w.writerow([r["seq"], datetime.fromtimestamp(r["ts"], timezone.utc).isoformat(), r["service"], r["actor"], r["action"],
                        r["target"], r["outcome"], json.dumps(r["detail"]), r["hash"], r["prev_hash"]])
        audit.append(p.username, "AUDIT_EXPORT", detail={"rows": len(rows), "filters": {"actor": actor, "action": action,
                     "service": service, "target": target, "q": q, "since": since, "until": until}})
        return Response(buf.getvalue(), media_type="text/csv",
                        headers={"Content-Disposition": "attachment; filename=karna_audit_trail.csv"})

    @app.exception_handler(AuthError)
    async def _auth_err(_: Request, e: AuthError) -> JSONResponse:
        return JSONResponse({"detail": e.code}, status_code=e.status)

    return app

