# ai-masking-gateway

An educational gateway connecting clients to OpenAI-compatible services. The administrator issues client tokens, assigns models and sets masking rules. The client sends text to FastAPI. The gateway replaces matches with aliases and returns the response as JSON or via Server-Sent Events.

## Installation and first run

Use Python 3.13. Run all commands from the project root.

### Windows (PowerShell)

```powershell
py -3.13 -m venv .venv
./.venv/Scripts/Activate.ps1
python -m pip install -r requirements.txt
```

### Linux and macOS (Bash)

```bash
python3.13 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

### Creating a master key

For a new installation, create a file containing 32 random bytes. The command will not overwrite an existing file. If you already have a key, specify its path at startup. Keep a backup separate from the database.

```bash
python -c "import secrets; open('master.key', 'xb').write(secrets.token_bytes(32))"
```

### Starting the server

In PowerShell set the variables in the current window and start the server.

```powershell
$env:DB_PATH = "gateway.sqlite"
$env:MASTER_KEY_PATH = "master.key"
$env:ADMIN_LOGIN = "admin"
$env:ADMIN_PASSWORD_HASH = python -m src.hash_password
python -m uvicorn src.web.main:app
```

In Bash use the following commands.

```bash
export DB_PATH=gateway.sqlite
export MASTER_KEY_PATH=master.key
export ADMIN_LOGIN=admin
export ADMIN_PASSWORD_HASH="$(python -m src.hash_password)"
python -m uvicorn src.web.main:app
```

Enter the password at the terminal prompt. The environment will store its bcrypt hash. Once the tables are created, open the [dashboard](http://127.0.0.1:8000/) and sign in as admin with this password. Health check — [GET /health](http://127.0.0.1:8000/health). Sessions last one hour. Stop the server with Ctrl+C. To restart in the same terminal, repeat only the last command.

## Connection setup

1. Under Gateways, enter a connection name, the base URL (for OpenAI — `https://api.openai.com/v1`) and the provider key. Leave “Active” checked. Use HTTPS for external services.
2. Enter one pair `public-name=provider-model` per line. Example — `demo=gpt-4o-mini`. Choose a model available to your account. Click “Add gateway”. When changing the URL you must enter the key again.
3. Under Keys, click “Issue key” and copy the token immediately. Enter `demo` in the models field and save. An empty list blocks all models. A limit of −1 removes the cap, 0 blocks requests. Usage is recorded when the provider reports it, so the last request may exceed the remaining quota. To disable a client, click “Revoke”.

Screenshot goes here

Screenshot goes here

## First request

The installed openai package can be used directly. Run the example in a second terminal in the same environment. Enter the client token from the dashboard. The provider may charge for a live request.

```python
from getpass import getpass
from openai import OpenAI

client = OpenAI(
    api_key=getpass("Client token: "),
    base_url="http://127.0.0.1:8000/v1",
)
print([item.id for item in client.models.list().data])
messages = [{"role": "user", "content": "Repeat the address test@example.org"}]
reply = client.chat.completions.create(model="demo", messages=messages)
print(reply.choices[0].message.content)

for chunk in client.chat.completions.create(
    model="demo", messages=messages, stream=True
):
    if chunk.choices:
        print(chunk.choices[0].delta.content or "", end="", flush=True)
```

Supported inputs include system, user and assistant text messages, one completion, up to 100 messages and up to 1 MiB of JSON. Pass only one of the parameters `max_tokens` and `max_completion_tokens`. To receive usage data in a stream, add `stream_options={"include_usage": True}`.

## Masking rules

Under Secrets, append the following line `\bDEMO-[0-9]{6}\b` and save. When you send `DEMO-123456` the provider will see an alias such as `[SECRET_…]`. If the model returns it unchanged, the client receives the original value. A counter will appear in the table. Send the same text again to repeat the check.

Screenshot goes here

Until you first save the rules, built-in patterns cover keys starting with 4ke- and sk-, email addresses, Russian phone numbers, SNILS numbers and some entries of the form password=value. Saving a rule set fully replaces the defaults. You can use up to 16 expressions of up to 500 characters. An empty list disables masking. Invalid expressions are rejected. The client Secrets field stores manual associations for tracking. Detection rules apply to all clients.

Regular expressions may miss sensitive data or mask ordinary text. Use fictional values for demonstrations. Statistics include HMAC, alias, timestamp, match count and last client ID. The reverse mapping exists only for the duration of a request.

## Paths and configuration

Set environment variables before startup. Relative paths are resolved from the working directory. Choose an existing parent directory for the database. Keep keys and local data out of Git.

| Variable | Purpose |
| --- | --- |
| DB_PATH | Path to the SQLite file, required |
| MASTER_KEY_PATH | Master key path, required |
| LOG_DIR | Log directory, defaults to logs |
| AUDIT_LOG_PATH | Actions, audit/audit.log under LOG_DIR |
| SECURITY_LOG_PATH | Incidents, security/security.log under LOG_DIR |
| SYSTEM_LOG_PATH | Startup, shutdown and errors, system/system.log under LOG_DIR |
| STATIC_DIR, TEMPLATES_DIR | Directories src/web/static and src/web/templates |
| ADMIN_LOGIN | Administrator username, at least three characters using Latin letters, digits, hyphens and underscores |
| ADMIN_PASSWORD_HASH | bcrypt hash of the administrator password |
| UPSTREAM_PROXY_URL | Optional proxy for outgoing requests |

The database represents client tokens as SHA-256 fingerprints. Provider keys are encrypted with AES-GCM. Names, routes, rules and quotas are visible to anyone who can read SQLite. Restrict directory permissions and keep secrets out of rules and URLs.

## Log verification and troubleshooting

At startup the gateway verifies the HMAC-SHA256 chain in the action log. Startup stops if the chain is broken. To demonstrate verification without changing the live log, run `pytest -v tests/test_hmac.py`. The chain alone cannot detect missing entries at the end. Incident and system logs are separate and unsigned. Use one process per data directory.

| Response | Action |
| --- | --- |
| 400, 413, 415 | Check the fields and size of JSON and Content-Type |
| 401, 403 | Check the client token and model list |
| 429 | Check usage and quota |
| 502, 503, 504 | Check the system log, database, route status, master key and provider availability |

## Checks

```bash
pytest
pytest --cov=src --cov-report=term-missing
black --check --line-length 79 src tests
flake8 src tests
```

Built-in documentation for HTTP routes is available on the running server at [Swagger UI](http://127.0.0.1:8000/docs).
