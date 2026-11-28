"""Local deploy state (IDs, ARNs, URLs; nothing secret) and secrets (mode 600), under ~/.zerostanding/<stack>/."""
import json
import os
import secrets
from datetime import datetime, timezone

import config

STATE = config.HOME / "state.json"
SECRETS = config.HOME / "secrets.json"


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _write(path, data, private):
    config.HOME.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2, default=str))
    if private:
        os.chmod(tmp, 0o600)
    tmp.replace(path)


def load():
    return json.loads(STATE.read_text()) if STATE.exists() else {}


def save(s):
    _write(STATE, s, private=False)


def update(**kw):
    s = load()
    s.update(kw)
    save(s)
    return s


def load_secrets():
    return json.loads(SECRETS.read_text()) if SECRETS.exists() else {}


def save_secrets(sec):
    _write(SECRETS, sec, private=True)


def deploy_id():
    """Random id for this deployment; part of every idempotency token, so a fresh deploy after a teardown never reuses the
    token of a deleted resource (a reused token gave ConflictException in the validation run)."""
    s = load()
    if "deploy_id" not in s:
        s["deploy_id"] = secrets.token_hex(4)
        s["created"] = now()
        save(s)
    return s["deploy_id"]


def run_dir(stage):
    d = config.HOME / "runs" / f"{datetime.now().strftime('%Y%m%d-%H%M%S')}-{stage}"
    d.mkdir(parents=True, exist_ok=True)
    return d
