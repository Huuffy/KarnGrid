from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

from .common import Group, Scope, Strict


class LoginRequest(Strict):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=128)


class MfaRequest(Strict):
    mfa_token: str = Field(min_length=10, max_length=2048)
    code: str = Field(min_length=6, max_length=16)


class StepUpRequest(Strict):
    code: str | None = Field(default=None, max_length=16)       # TOTP for MFA users
    password: str | None = Field(default=None, max_length=128)  # password re-entry for others


class RefreshRequest(Strict):
    refresh_token: str | None = Field(default=None, max_length=256)


class UserOut(BaseModel):
    username: str
    display_name: str
    group: Group
    permissions: list[str]
    scope: Scope
    mfa_enabled: bool
    is_demo: bool


class LoginOk(BaseModel):
    status: Literal["ok"] = "ok"
    access_token: str
    token_type: Literal["Bearer"] = "Bearer"
    expires_in: int
    refresh_token: str | None = None  # native clients only (X-Client: native)
    user: UserOut


class MfaRequired(BaseModel):
    status: Literal["mfa_required"] = "mfa_required"
    mfa_token: str


class TokenPair(BaseModel):
    access_token: str
    token_type: Literal["Bearer"] = "Bearer"
    expires_in: int
    refresh_token: str | None = None


class DemoAccount(BaseModel):
    username: str
    display_name: str
    group: Group
    scope_level: str
    scope_code: str
    region: str | None
    password: str
    mfa_required: bool
    totp_uri: str | None


class AuthConfig(BaseModel):
    env: str
    demo_accounts_enabled: bool
