from __future__ import annotations

import time
from dataclasses import dataclass
from uuid import uuid4

import bcrypt
import jwt
from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, Field


JWT_SECRET = "dev-secret"


def _id(prefix: str) -> str:
    return f"{prefix}_{uuid4().hex[:10]}"


@dataclass
class Tenant:
    id: str
    name: str


@dataclass
class User:
    id: str
    tenant_id: str
    email: str
    password_hash: bytes
    role: str


@dataclass
class Document:
    id: str
    tenant_id: str
    title: str
    body: str
    created_at: float


TENANTS: dict[str, Tenant] = {}
USERS_BY_EMAIL: dict[tuple[str, str], User] = {}  # (tenant_id, email) -> user
DOCS: dict[str, Document] = {}


class TenantCreateIn(BaseModel):
    name: str = Field(min_length=1)


class RegisterIn(BaseModel):
    tenant_id: str
    email: str
    password: str = Field(min_length=6)
    role: str = Field(default="member", pattern="^(member|admin)$")


class LoginIn(BaseModel):
    tenant_id: str
    email: str
    password: str


class TokenOut(BaseModel):
    token: str


class DocumentCreateIn(BaseModel):
    title: str = Field(min_length=1)
    body: str = Field(min_length=1)


def _issue_token(*, user: User) -> str:
    now = int(time.time())
    payload = {"sub": user.id, "tenant_id": user.tenant_id, "role": user.role, "iat": now, "exp": now + 60 * 60 * 24}
    return jwt.encode(payload, JWT_SECRET, algorithm="HS256")


def _require_claims(authorization: str | None = Header(default=None)) -> dict:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="Missing Bearer token")
    token = authorization.split(" ", 1)[1].strip()
    try:
        return jwt.decode(token, JWT_SECRET, algorithms=["HS256"])
    except jwt.PyJWTError:
        raise HTTPException(status_code=401, detail="Invalid token")


app = FastAPI(title="samp-py-multitenant-saas")


@app.get("/health")
def health():
    return {"ok": True}


@app.post("/api/v1/tenants")
def create_tenant(body: TenantCreateIn):
    tid = _id("tnt")
    TENANTS[tid] = Tenant(id=tid, name=body.name)
    return {"tenantId": tid}


@app.post("/api/v1/auth/register", response_model=TokenOut)
def register(body: RegisterIn):
    if body.tenant_id not in TENANTS:
        raise HTTPException(status_code=404, detail="Tenant not found")
    email = body.email.lower().strip()
    key = (body.tenant_id, email)
    if key in USERS_BY_EMAIL:
        raise HTTPException(status_code=409, detail="Email already registered in tenant")
    uid = _id("user")
    password_hash = bcrypt.hashpw(body.password.encode("utf-8"), bcrypt.gensalt())
    user = User(id=uid, tenant_id=body.tenant_id, email=email, password_hash=password_hash, role=body.role)
    USERS_BY_EMAIL[key] = user
    return TokenOut(token=_issue_token(user=user))


@app.post("/api/v1/auth/login", response_model=TokenOut)
def login(body: LoginIn):
    email = body.email.lower().strip()
    user = USERS_BY_EMAIL.get((body.tenant_id, email))
    if not user or not bcrypt.checkpw(body.password.encode("utf-8"), user.password_hash):
        raise HTTPException(status_code=401, detail="Invalid credentials")
    return TokenOut(token=_issue_token(user=user))


@app.get("/api/v1/documents")
def list_documents(claims: dict = Depends(_require_claims)):
    tenant_id = str(claims.get("tenant_id"))
    docs = [d for d in DOCS.values() if d.tenant_id == tenant_id]
    return {"documents": [{"id": d.id, "title": d.title, "body": d.body, "createdAt": d.created_at} for d in docs]}


@app.post("/api/v1/documents")
def create_document(body: DocumentCreateIn, claims: dict = Depends(_require_claims)):
    if claims.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Admin role required")
    tenant_id = str(claims.get("tenant_id"))
    did = _id("doc")
    doc = Document(id=did, tenant_id=tenant_id, title=body.title, body=body.body, created_at=time.time())
    DOCS[did] = doc
    return {"id": doc.id}


if __name__ == "__main__":
    import os

    import uvicorn

    JWT_SECRET = os.getenv("JWT_SECRET", JWT_SECRET)
    port = int(os.getenv("PORT", "3000"))
    uvicorn.run("app.main:app", host="0.0.0.0", port=port, reload=False)

