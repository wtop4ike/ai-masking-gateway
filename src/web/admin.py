from hashlib import sha256
from pathlib import Path

import bcrypt
from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import FileResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

from ..ai.prompt_secrets import compile_secret_rules, load_secret_rules
from ..config import get_required_env
from ..database import keys_dao, secrets_dao

templates = Jinja2Templates(directory=Path(__file__).parent / "templates")


def record_id(value: str) -> str:
    return sha256(value.encode()).hexdigest()


def admin_router(session, generate_api_key):
    public = APIRouter()

    @public.get("/")
    async def login_page():
        return FileResponse(Path(__file__).parent / "templates" / "login.html")

    @public.post("/")
    def login(request: Request, login: str = Form(), password: str = Form()):
        admin_login = get_required_env("ADMIN_LOGIN", default="")
        password_hash = get_required_env("ADMIN_PASSWORD_HASH", default="")
        if not admin_login or not password_hash:
            raise HTTPException(503, "Admin credentials are not configured")
        password_bytes = password.encode("utf-8")
        try:
            valid_password = len(password_bytes) <= 72 and bcrypt.checkpw(
                password_bytes, password_hash.encode("utf-8")
            )
        except ValueError:
            raise HTTPException(503, "Invalid admin password hash") from None
        if login != admin_login or not valid_password:
            raise HTTPException(401, "Invalid login or password")
        response = RedirectResponse("/admin/keys", status_code=303)
        response.set_cookie(
            "admin_session",
            session.sign(),
            max_age=3600,
            path="/admin",
            httponly=True,
            secure=request.url.scheme == "https",
            samesite="lax",
        )
        return response

    def require_admin(request: Request):
        token = request.cookies.get("admin_session", "")
        if not session.verify(token):
            raise HTTPException(303, headers={"Location": "/"})

    router = APIRouter(prefix="/admin", dependencies=[Depends(require_admin)])

    async def render_keys(request, issued_key=None):
        keys = await keys_dao.get_all_keys()
        secrets = await secrets_dao.get_all_secrets()
        return templates.TemplateResponse(
            request,
            "keys.html",
            {
                "keys": keys,
                "secrets": secrets,
                "record_id": record_id,
                "issued_key": issued_key,
            },
        )

    @router.get("/keys")
    async def list_keys(request: Request):
        return await render_keys(request)

    @router.post("/keys")
    async def issue_key(request: Request):
        """Issue a key and log the administrator action.

        :param request: Request from an active administrator session.
        :returns: Page displaying the token for one-time copying.
        """
        key = await generate_api_key()
        await keys_dao.create_key(key)
        request.app.state.audit_logger.log_audit_event(
            "admin", "key_issued", record_id(key)
        )
        response = await render_keys(request, issued_key=key)
        response.headers["Cache-Control"] = "no-store"
        return response

    @router.post("/keys/{key_id}")
    async def edit_key(
        request: Request,
        key_id: str,
        action: str = Form(),
        limit: int = Form(-1, ge=-1),
        models: str = Form(""),
        secret_ids: list[str] | None = Form(None),
    ):
        """Save settings or revoke a key and log the action.

        :param request: Request from an active administrator session.
        :param key_id: Key fingerprint.
        :param action: Save or revoke operation.
        :param limit: Token quota.
        :param models: Comma-separated model names.
        :param secret_ids: Linked secret IDs.
        :returns: Redirect to the key list.
        :raises HTTPException: Unknown key or operation.
        """
        keys = await keys_dao.get_all_keys()
        if key_id not in keys:
            raise HTTPException(404)
        if action == "revoke":
            await keys_dao.revoke_key_by_id(key_id)
        elif action == "save":
            secrets = await secrets_dao.get_all_secrets()
            selected = set(secret_ids or [])
            model_names = [name.strip() for name in models.split(",")]
            await keys_dao.update_key_by_id(
                key_id,
                limit,
                [name for name in model_names if name],
                [secret for secret in secrets if record_id(secret) in selected],
            )
        else:
            raise HTTPException(400)
        request.app.state.audit_logger.log_audit_event(
            "admin", "key_revoked" if action == "revoke" else "key_updated", key_id
        )
        return RedirectResponse("/admin/keys", status_code=303)

    @router.post("/secrets/rules")
    async def update_rules(rules: str = Form("", max_length=10_000)):
        """Validate and save secret detection rules."""
        try:
            compile_secret_rules(rules)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from None
        await secrets_dao.save_secret_rules(rules)
        return RedirectResponse("/admin/secrets", status_code=303)

    @router.get("/secrets")
    async def list_secrets(request: Request):
        secrets = await secrets_dao.get_all_secrets()
        return templates.TemplateResponse(
            request,
            "secrets.html",
            {"secrets": secrets.values(), "rules": await load_secret_rules()},
        )

    public.include_router(router)
    return public
