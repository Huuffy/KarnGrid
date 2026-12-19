"""Authentication logic, independent of HTTP: login with uniform timing, throttling and soft
lockout; TOTP MFA; sessions; refresh rotation with reuse detection (family revoke); step-up; WS tickets."""
from __future__ import annotations

import hashlib
import json
import secrets
import time
from dataclasses import dataclass
from typing import Any, Callable

from karna_common import rbac
from karna_common.audit import AuditLog
from karna_common.auth import STEP_UP_ACR
from karna_common.ratelimit import SlidingWindowLimiter
from karna_security import fieldcrypto, passwords, tokens, totp

from .repo import IdentityRepo

from karna_common.settings import load_toml as _lt
_P = _lt("policy")["identity"]
IDLE_S = _P["idle_session_s"]
ABS_S = _P["absolute_session_s"]
ABS_ADMIN_S = _P["absolute_session_admin_s"]
MFA_TTL_S = _P["mfa_token_ttl_s"]
WS_TICKET_TTL_S = _P["ws_ticket_ttl_s"]
IP_LIMIT, USER_LIMIT, WINDOW_S = _P["ip_attempts_per_min"], _P["user_attempts_per_min"], 60
LOCK_AFTER = _P["lock_after_failures"]


def _h(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


class AuthError(Exception):
    def __init__(self, code: str, status: int = 401):
        super().__init__(code)
        self.code, self.status = code, status


@dataclass
class Issued:
    access_token: str
    expires_in: int
    refresh_token: str
    user: dict[str, Any]


class AuthService:
    def __init__(self, repo: IdentityRepo, keys: tokens.KeyStore, audit: AuditLog, crypto: fieldcrypto.FieldCrypto,
                 limiter: SlidingWindowLimiter | None = None, clock: Callable[[], float] = time.time):
        self.repo, self.keys, self.audit, self.crypto = repo, keys, audit, crypto
        self.limiter = limiter or SlidingWindowLimiter()
        self.clock = clock

    # ---------------- helpers ----------------
    def user_out(self, u: dict[str, Any]) -> dict[str, Any]:
        return {"username": u["username"], "display_name": u["display_name"], "group": u["grp"],
                "permissions": rbac.permissions_for(u["grp"]),
                "scope": {"level": u["scope_level"], "code": u["scope_code"], "region": u["scope_region"]},
                "mfa_enabled": bool(u["mfa_secret_enc"]), "is_demo": bool(u["is_demo"])}

    def _access(self, u: dict[str, Any], sid: str, amr: list[str], *, step_up: bool = False,
                auth_time: float | None = None) -> str:
        claims = {"sub": u["username"], "grp": u["grp"], "perms": rbac.permissions_for(u["grp"]),
                  "scp": {"level": u["scope_level"], "code": u["scope_code"], "region": u["scope_region"]},
                  "sid": sid, "demo": bool(u["is_demo"]), "amr": amr,
                  "auth_time": int(auth_time or self.clock())}
        if step_up:
            claims["acr"] = STEP_UP_ACR
        return tokens.issue(self.keys.signing_key(), claims, now=self.clock())

    def _new_session(self, u: dict[str, Any], amr: list[str], client: str, meta: dict[str, Any]) -> Issued:
        now = self.clock()
        sid = secrets.token_hex(16)
        abs_s = ABS_ADMIN_S if u["grp"] == "admin" else ABS_S
        rt = secrets.token_urlsafe(32)
        with self.repo.oltp.tx() as c:
            c.execute("INSERT INTO id_session (sid, username, created_at, last_seen, abs_expiry, idle_s, client, "
                      "device_id, user_agent, ip, amr) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                      (sid, u["username"], now, now, now + abs_s, IDLE_S, client, meta.get("device_id"),
                       (meta.get("user_agent") or "")[:200], meta.get("ip"), json.dumps(amr)))
            c.execute("INSERT INTO id_refresh (token_hash, sid, parent_hash, issued_at) VALUES (?,?,?,?)",
                      (_h(rt), sid, None, now))
        self.audit.append(u["username"], "LOGIN_OK", target=sid, detail={"client": client, "amr": amr,
                                                                         "ip": meta.get("ip")})
        return Issued(self._access(u, sid, amr, auth_time=now), tokens.ACCESS_TTL_S, rt, self.user_out(u))

    # ---------------- login ----------------
    def login(self, username: str, password: str, *, ip: str, client: str = "web",
              meta: dict[str, Any] | None = None) -> Issued | str:
        """Returns Issued, or an MFA token string when the user has TOTP. Raises AuthError."""
        meta = (meta or {}) | {"ip": ip}
        uname = username.strip().lower()
        if not self.limiter.hit(f"ip:{ip}", IP_LIMIT, WINDOW_S) or \
           not self.limiter.hit(f"user:{uname}", USER_LIMIT, WINDOW_S):
            self.audit.append(uname, "LOGIN_THROTTLED", outcome="deny", detail={"ip": ip})
            raise AuthError("too_many_attempts", 429)
        u = self.repo.user(uname)
        ok = passwords.verify_password(password, u["pw_hash"] if u else None)
        now = self.clock()
        if u and u["locked_until"] > now:
            self.audit.append(uname, "LOGIN_FAIL", outcome="deny", detail={"ip": ip, "reason": "locked"})
            raise AuthError("invalid_credentials")
        if not ok or not u or u["disabled"]:
            if u:
                fails = u["failed_count"] + 1
                lock = now + min(30 * 2 ** (fails - LOCK_AFTER), 900) if fails >= LOCK_AFTER else 0
                self.repo.c.execute("UPDATE id_user SET failed_count=?, locked_until=? WHERE username=?",
                                    (fails, lock, uname))
                if lock:
                    self.audit.append(uname, "LOCKOUT", outcome="deny", detail={"ip": ip, "fails": fails})
            self.audit.append(uname, "LOGIN_FAIL", outcome="deny", detail={"ip": ip})
            raise AuthError("invalid_credentials")
        self.repo.c.execute("UPDATE id_user SET failed_count=0, locked_until=0 WHERE username=?", (uname,))
        if u["mfa_secret_enc"]:
            return tokens.issue(self.keys.signing_key(), {"sub": uname, "client": client, "amr": ["pwd"]},
                                ttl_s=MFA_TTL_S, typ="mfa+jwt", audience="karna-mfa", now=now)
        return self._new_session(u, ["pwd"], client, meta)

    def _check_totp(self, u: dict[str, Any], code: str) -> bool:
        secret = self.crypto.decrypt(u["mfa_secret_enc"], "id_user.mfa_secret")
        step = totp.verify(secret, code, u["totp_last_step"], now=self.clock())
        if step is not None:
            self.repo.c.execute("UPDATE id_user SET totp_last_step=? WHERE username=?", (step, u["username"]))
            return True
        # recovery code (single use)
        r = self.repo.c.execute("UPDATE id_recovery_code SET used_at=? WHERE username=? AND code_hash=? AND "
                                "used_at IS NULL", (self.clock(), u["username"], _h(code)))
        return r.rowcount == 1

    def mfa(self, mfa_token: str, code: str, *, ip: str, meta: dict[str, Any] | None = None) -> Issued:
        keys = tokens.public_keys_from_jwks(self.keys.jwks())
        try:
            c = tokens.verify(mfa_token, keys, typ="mfa+jwt", audience="karna-mfa")
        except tokens.TokenError:
            raise AuthError("invalid_mfa_token") from None
        if not self.limiter.hit(f"mfa:{c['sub']}", USER_LIMIT, WINDOW_S):
            raise AuthError("too_many_attempts", 429)
        u = self.repo.user(c["sub"])
        if not u or not u["mfa_secret_enc"] or not self._check_totp(u, code):
            self.audit.append(c["sub"], "MFA_FAIL", outcome="deny", detail={"ip": ip})
            raise AuthError("invalid_code")
        return self._new_session(u, ["pwd", "otp"], c.get("client", "web"), (meta or {}) | {"ip": ip})

    # ---------------- refresh / logout ----------------
    def refresh(self, refresh_token: str, *, ip: str) -> Issued:
        now = self.clock()
        th = _h(refresh_token)
        with self.repo.oltp.tx() as c:
            r = c.execute("SELECT * FROM id_refresh WHERE token_hash=?", (th,)).fetchone()
            if not r:
                raise AuthError("invalid_refresh")
            s = c.execute("SELECT * FROM id_session WHERE sid=?", (r["sid"],)).fetchone()
            if r["used_at"] is not None:
                # Reuse of a rotated token: assume theft, revoke the whole family (session).
                c.execute("UPDATE id_session SET revoked_at=?, revoked_reason='refresh_reuse' WHERE sid=? AND "
                          "revoked_at IS NULL", (now, r["sid"]))
                reuse = True
            else:
                reuse = False
                if s["revoked_at"] or now > s["abs_expiry"] or now - s["last_seen"] > s["idle_s"]:
                    raise AuthError("session_expired")
                new_rt = secrets.token_urlsafe(32)
                c.execute("UPDATE id_refresh SET used_at=? WHERE token_hash=?", (now, th))
                c.execute("INSERT INTO id_refresh (token_hash, sid, parent_hash, issued_at) VALUES (?,?,?,?)",
                          (_h(new_rt), r["sid"], th, now))
                c.execute("UPDATE id_session SET last_seen=? WHERE sid=?", (now, r["sid"]))
        if reuse:
            self.audit.append(s["username"], "REFRESH_REUSE", target=s["sid"], outcome="deny", detail={"ip": ip})
            raise AuthError("refresh_reuse")
        u = self.repo.user(s["username"])
        if not u or u["disabled"]:
            raise AuthError("session_expired")
        amr = json.loads(s["amr"])
        return Issued(self._access(u, s["sid"], amr, auth_time=s["created_at"]), tokens.ACCESS_TTL_S, new_rt,
                      self.user_out(u))

    def logout(self, refresh_token: str | None, sid: str | None, actor: str = "anonymous") -> None:
        now = self.clock()
        if refresh_token:
            r = self.repo.c.execute("SELECT sid FROM id_refresh WHERE token_hash=?", (_h(refresh_token),)).fetchone()
            sid = r["sid"] if r else sid
        if sid:
            self.repo.c.execute("UPDATE id_session SET revoked_at=?, revoked_reason='logout' WHERE sid=? AND "
                                "revoked_at IS NULL", (now, sid))
            self.audit.append(actor, "LOGOUT", target=sid)

    def session_active(self, sid: str) -> bool:
        s = self.repo.session(sid)
        now = self.clock()
        return bool(s and not s["revoked_at"] and now <= s["abs_expiry"])

    # ---------------- step-up ----------------
    def step_up(self, username: str, sid: str, *, code: str | None, password: str | None, ip: str) -> Issued:
        u = self.repo.user(username)
        if not u or not self.session_active(sid):
            raise AuthError("session_expired")
        if not self.limiter.hit(f"stepup:{username}", USER_LIMIT, WINDOW_S):
            raise AuthError("too_many_attempts", 429)
        if u["mfa_secret_enc"]:
            ok = bool(code) and self._check_totp(u, code)
            amr = ["pwd", "otp"]
        else:
            ok = bool(password) and passwords.verify_password(password, u["pw_hash"])
            amr = ["pwd"]
        if not ok:
            self.audit.append(username, "STEP_UP", outcome="deny", detail={"ip": ip})
            raise AuthError("step_up_failed")
        self.audit.append(username, "STEP_UP", target=sid, detail={"ip": ip})
        return Issued(self._access(u, sid, amr, step_up=True), tokens.ACCESS_TTL_S, "", self.user_out(u))

    # ---------------- WebSocket tickets ----------------
    def ws_ticket(self, claims: dict[str, Any]) -> str:
        t = secrets.token_urlsafe(32)
        keep = {k: claims[k] for k in ("sub", "grp", "perms", "scp", "sid") if k in claims}
        self.repo.c.execute("INSERT INTO id_ws_ticket VALUES (?,?,?,?,NULL)",
                            (_h(t), claims["sub"], json.dumps(keep), self.clock() + WS_TICKET_TTL_S))
        return t

    def redeem_ws_ticket(self, ticket: str) -> dict[str, Any]:
        now = self.clock()
        r = self.repo.c.execute("UPDATE id_ws_ticket SET used_at=? WHERE ticket_hash=? AND used_at IS NULL AND "
                                "expires_at>=? RETURNING claims", (now, _h(ticket), now)).fetchone()
        if not r:
            raise AuthError("invalid_ticket")
        return json.loads(r["claims"])
