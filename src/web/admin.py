"""Gateway administration routes."""

from hashlib import sha256
from pathlib import Path
from sqlite3 import IntegrityError
from urllib.parse import urlsplit

import bcrypt
from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import FileResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

from ..ai.prompt_secrets import compile_secret_rules, load_secret_rules
from ..config import get_required_env
from ..database import gateways, keys_dao, secrets_dao

templates_dir = Path(
    get_required_env("TEMPLATES_DIR", "")
    or Path(__file__).parent / "templates"
).expanduser()
templates = Jinja2Templates(directory=templates_dir)


def record_id(value: str) -> str:
    """Compute a record ID for the dashboard form.

    :param value: Value requiring a stable ID.
    :returns: SHA-256 digest in hexadecimal.
    """
    return sha256(value.encode()).hexdigest()


def admin_router(session, generate_api_key):
    """Create login pages and protected dashboard routes.

    :param session: Session signer and verifier.
    :param generate_api_key: Asynchronous token generator.
    :returns: Router with public and protected pages.
    """
    public = APIRouter()

    @public.get("/")
    async def login_page():
        """Serve the administrator login form.

        :returns: HTML login page.
        """
        path = templates_dir / "login.html"
        if not path.is_file():
            raise HTTPException(503, "Admin page unavailable")
        return FileResponse(path)

    @public.post("/")
    def login(request: Request, login: str = Form(), password: str = Form()):
        """Verify credentials and set the session cookie.

        :param request: Request determining the scheme HTTP or HTTPS.
        :param login: Administrator username.
        :param password: Password from the form.
        :returns: Redirect to the key list.
        :raises HTTPException: Invalid credentials or missing login settings.
        """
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
            logger = getattr(request.app.state, "audit_logger", None)
            if logger:
                logger.log_security_event(
                    "WARNING",
                    "admin_login_failed",
                    request.client.host if request.client else None,
                    "Login denied",
                )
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
        """Verify the cookie of the administrator session.

        :param request: Request to a protected route.
        :returns: None for a valid session.
        :raises HTTPException: Redirect to login without an active session.
        """
        token = request.cookies.get("admin_session", "")
        if not session.verify(token):
            raise HTTPException(303, headers={"Location": "/"})

    router = APIRouter(prefix="/admin", dependencies=[Depends(require_admin)])

    async def render_keys(request, issued_key=None):
        """Render keys and available bindings.

        :param request: Administrator request.
        :param issued_key: Newly issued token or None.
        :returns: HTML response listing keys.
        """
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
        """Show client keys.

        :param request: Administrator request.
        :returns: HTML key list page.
        """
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
        limit: int = Form(-1, ge=-1, le=2**63 - 1),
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
                [
                    secret
                    for secret in secrets
                    if record_id(secret) in selected
                ],
            )
        else:
            raise HTTPException(400)
        request.app.state.audit_logger.log_audit_event(
            "admin",
            "key_revoked" if action == "revoke" else "key_updated",
            key_id,
        )
        return RedirectResponse("/admin/keys", status_code=303)

    @router.post("/secrets/rules")
    async def update_rules(
        request: Request, rules: str = Form("", max_length=10_000)
    ):
        """Validate and save secret detection rules.

        :param request: Administrator request.
        :param rules: Text containing regular expressions.
        :returns: Redirect to the secrets page.
        :raises HTTPException: Cannot compile rules.
        """
        try:
            compile_secret_rules(rules)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from None
        await secrets_dao.save_secret_rules(rules)
        request.app.state.audit_logger.log_audit_event(
            "admin", "rules_updated", "/admin/secrets"
        )
        return RedirectResponse("/admin/secrets", status_code=303)

    @router.get("/secrets")
    async def list_secrets(request: Request):
        """Show aliases, statistics and detection rules.

        :param request: Administrator request.
        :returns: HTML secrets page.
        """
        secrets = await secrets_dao.get_all_secrets()
        return templates.TemplateResponse(
            request,
            "secrets.html",
            {"secrets": secrets.values(), "rules": await load_secret_rules()},
        )

    @router.get("/gateways")
    async def gateway_list(request: Request):
        """Show connection settings without keys.

        :param request: Administrator request.
        :returns: Connections and model bindings page.
        """
        return templates.TemplateResponse(
            request,
            "gateways.html",
            {"gateways": await gateways.list_gateways()},
        )

    @router.post("/gateways")
    async def gateway_save(
        request: Request,
        name: str = Form(max_length=100),
        url: str = Form(max_length=2048),
        api_key: str = Form("", max_length=4096),
        enabled: bool = Form(False),
        bindings: str = Form("", max_length=10000),
    ):
        """Save a connection and public model bindings.

        :param request: Administrator request.
        :param name: Stable connection name.
        :param url: Base API URL.
        :param api_key: New provider key.
        :param enabled: Whether the connection is enabled.
        :param bindings: Lines in the form public_name=model_provider.
        :returns: Redirect to the connection list.
        :raises HTTPException: Invalid settings or duplicate model name.
        """
        try:
            name, url = name.strip(), url.strip().rstrip("/")
            address = urlsplit(url)
            if (
                not name
                or address.scheme not in ("http", "https")
                or not address.hostname
                or address.port == 0
                or address.username is not None
                or address.query
                or address.fragment
                or address.path.endswith("/chat/completions")
            ):
                raise ValueError("Enter a name and base HTTP(S) URL API")
            models = {}
            for line in bindings.splitlines():
                if not line.strip():
                    continue
                alias, _, model = (
                    part.strip() for part in line.partition("=")
                )
                if not alias or not model or alias in models:
                    raise ValueError(
                        "Each model requires a unique pair of name=model"
                    )
                models[alias] = model
            await gateways.save_gateway(name, url, api_key, enabled, models)
        except IntegrityError:
            raise HTTPException(409, "Model name already in use") from None
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from None
        request.app.state.audit_logger.log_audit_event(
            "admin", "gateway_saved", name
        )
        return RedirectResponse("/admin/gateways", status_code=303)

    public.include_router(router)
    return public
