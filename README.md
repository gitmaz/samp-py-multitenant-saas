# samp-py-multitenant-saas

Python equivalent of `maz/nodejs/samp-node-multitenant-saas`.

Parity targets:
- JWT includes `tenant_id` + `role`
- Tenant-scoped data (this sample enforces scoping in app code; Node sample mentions Postgres RLS)
- RBAC: `admin` required to create documents

## Run
```powershell
cd maz\python\samp-py-multitenant-saas
python -m venv .venv
.\.venv\Scripts\pip install -r requirements.txt
.\.venv\Scripts\python -m app.main
```

## Endpoints
- `GET /health`
- `POST /api/v1/tenants`
- `POST /api/v1/auth/register`
- `POST /api/v1/auth/login`
- `GET /api/v1/documents`
- `POST /api/v1/documents` (admin only)
