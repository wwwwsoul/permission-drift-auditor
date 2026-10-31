"""
Cross-App Permission Drift Auditor — FastAPI backend (hackathon MVP).

Per-user sessions, SQLite persistence, and a plaintext demo_users.json cheat sheet.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Annotated, Literal
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import Request as UrlRequest, urlopen

from cryptography.fernet import Fernet, InvalidToken
from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import RedirectResponse
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------

ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT / "data"
USERS_FILE = DATA_DIR / "demo_users.json"
DB_PATH = DATA_DIR / "auditor.db"
FRONTEND_DIR = ROOT / "frontend"
SESSION_COOKIE = "pda_session"
GOOGLE_AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
GOOGLE_USERINFO_URL = "https://openidconnect.googleapis.com/v1/userinfo"
GOOGLE_REPORTS_URL = (
    "https://admin.googleapis.com/admin/reports/v1/activity/users/all/applications/token"
)
GOOGLE_REPORTS_SCOPE = "https://www.googleapis.com/auth/admin.reports.audit.readonly"
GOOGLE_OAUTH_STATE_TTL_SECONDS = 600
GOOGLE_LOG_LOOKBACK_DAYS = 180
GOOGLE_SYNC_OVERLAP_HOURS = 24
SESSION_TTL_SECONDS = 60 * 60 * 12
ENCRYPTED_TOKEN_PREFIX = "fernet:"

# ---------------------------------------------------------------------------
# Risk catalog
# ---------------------------------------------------------------------------

RiskLevel = Literal["Low", "Medium", "High"]

SCOPE_RISK: dict[str, RiskLevel] = {
    "openid": "Low",
    "email": "Low",
    "profile": "Low",
    "calendar.readonly": "Low",
    "calendar.events.readonly": "Low",
    "user.read": "Low",
    "channels:history": "Low",
    "files:read": "Low",
    "repo:status": "Low",
    "read:user": "Low",
    "calendar.events": "Medium",
    "drive.file": "Medium",
    "chat:write": "Medium",
    "users:read": "Medium",
    "files:write": "Medium",
    "mail.read": "Medium",
    "contacts.readonly": "Medium",
    "tasks": "Medium",
    "gmail.readonly": "High",
    "gmail.send": "High",
    "gmail.modify": "High",
    "drive": "High",
    "drive.readonly": "High",
    "admin.directory.user.readonly": "High",
    "mail.send": "High",
    "mail.readwrite": "High",
    "offline_access": "High",
    "repo": "High",
    "admin": "High",
    "users:read.email": "High",
}

DRIFT_RISK_RANK = {"Low": 1, "Medium": 2, "High": 3}
DEFAULT_DRIFT: dict[str, list[str]] = {
    "cal-sync": ["gmail.readonly", "drive.file"],
    "slack-bridge": ["users:read.email", "files:write"],
    "code-review": ["repo", "admin"],
    "focus-notes": ["drive", "gmail.send"],
    "mail-sort": ["gmail.modify", "gmail.send"],
    "deploy-bot": ["repo", "admin"],
    "crm-connect": ["mail.send", "users:read.email"],
    "zoom-notes": ["drive", "offline_access"],
    "invoice-grab": ["drive", "mail.readwrite"],
}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 260_000)
    return f"pbkdf2_sha256$260000${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    if not stored.startswith("pbkdf2_sha256$"):
        return hmac.compare_digest(password.encode("utf-8"), stored.encode("utf-8"))
    try:
        algorithm, iteration_text, salt_hex, digest_hex = stored.split("$", 3)
        iterations = int(iteration_text)
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(digest_hex)
    except (ValueError, TypeError):
        return False
    if algorithm != "pbkdf2_sha256" or not 100_000 <= iterations <= 1_000_000:
        return False
    actual = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, iterations
    )
    return hmac.compare_digest(actual, expected)


def classify_scope(scope: str) -> RiskLevel:
    normalized = scope.rsplit("/", 1)[-1]
    if normalized == "userinfo.email":
        normalized = "email"
    elif normalized == "userinfo.profile":
        normalized = "profile"
    elif normalized == "admin.reports.audit.readonly":
        normalized = "admin.directory.user.readonly"
    return SCOPE_RISK.get(normalized, "Medium")


def load_user_file() -> list[dict]:
    payload = json.loads(USERS_FILE.read_text(encoding="utf-8"))
    return payload["users"]


# ---------------------------------------------------------------------------
# Domain models
# ---------------------------------------------------------------------------


class ConnectedApp(BaseModel):
    id: str
    name: str
    vendor: str
    description: str
    connected_at: str
    baseline_scopes: list[str]
    current_scopes: list[str]
    revoked: bool = False
    watched: bool = False


class ScopeDiff(BaseModel):
    scope: str
    risk: RiskLevel


class DriftReport(BaseModel):
    app_id: str
    app_name: str
    vendor: str
    description: str
    revoked: bool
    watched: bool
    baseline_scopes: list[str]
    current_scopes: list[str]
    added_scopes: list[ScopeDiff]
    removed_scopes: list[str]
    drift_detected: bool
    drift_accepted: bool = False
    overall_risk: Literal["Safe", "Low", "Medium", "High"]
    alert_message: str | None = None
    risk_score: int


class Alert(BaseModel):
    id: str
    app_id: str
    app_name: str
    severity: RiskLevel
    added_scopes: list[ScopeDiff]
    message: str
    triggered_at: str
    acknowledged: bool = False
    accepted: bool = False


class UserPublic(BaseModel):
    id: str
    username: str
    display_name: str
    role: str
    theme: Literal["light", "dark"]
    story: str
    is_demo: bool


class LoginRequest(BaseModel):
    username: str
    password: str


class UserCreateRequest(BaseModel):
    username: str = Field(min_length=3, max_length=32, pattern=r"^[a-zA-Z0-9_.-]+$")
    password: str = Field(min_length=8, max_length=128)
    display_name: str = Field(min_length=1, max_length=80)
    role: str = Field(min_length=1, max_length=80)


class LoginResponse(UserPublic):
    session_token: str


class ThemeRequest(BaseModel):
    theme: Literal["light", "dark"]


class SimulateRequest(BaseModel):
    app_id: str | None = Field(default=None)
    extra_scopes: list[str] | None = Field(default=None)


class ActivityItem(BaseModel):
    id: int
    message: str
    created_at: str


class GoogleGrantReport(BaseModel):
    user_email: str
    client_id: str
    app_name: str
    baseline_scopes: list[str]
    current_scopes: list[str]
    added_scopes: list[ScopeDiff]
    removed_scopes: list[str]
    drift_detected: bool
    overall_risk: Literal["Safe", "Low", "Medium", "High"]
    last_event_at: str
    revoked: bool


class GoogleScopeRequest(BaseModel):
    user_email: str
    client_id: str
    app_name: str
    requested_scopes: list[ScopeDiff]
    added_scopes: list[ScopeDiff]
    status: Literal["requested", "approved", "partially_approved", "denied"]
    requested_at: str


class GoogleWorkspaceStatus(BaseModel):
    configured: bool
    connected: bool
    admin_email: str | None = None
    connected_at: str | None = None
    last_sync_at: str | None = None


# ---------------------------------------------------------------------------
# SQLite
# ---------------------------------------------------------------------------


def db() -> sqlite3.Connection:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_schema(conn: sqlite3.Connection) -> None:
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id TEXT PRIMARY KEY,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            display_name TEXT NOT NULL,
            role TEXT NOT NULL,
            theme TEXT NOT NULL DEFAULT 'dark',
            story TEXT NOT NULL DEFAULT '',
            is_demo INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS sessions (
            token TEXT PRIMARY KEY,
            user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS apps (
            user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            app_id TEXT NOT NULL,
            name TEXT NOT NULL,
            vendor TEXT NOT NULL,
            description TEXT NOT NULL,
            connected_at TEXT NOT NULL,
            baseline_scopes TEXT NOT NULL,
            current_scopes TEXT NOT NULL,
            revoked INTEGER NOT NULL DEFAULT 0,
            watched INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (user_id, app_id)
        );
        CREATE TABLE IF NOT EXISTS alert_acks (
            user_id TEXT NOT NULL,
            app_id TEXT NOT NULL,
            acknowledged INTEGER NOT NULL DEFAULT 0,
            accepted INTEGER NOT NULL DEFAULT 0,
            fingerprint TEXT NOT NULL DEFAULT '',
            triggered_at TEXT NOT NULL DEFAULT '',
            PRIMARY KEY (user_id, app_id)
        );
        CREATE TABLE IF NOT EXISTS activity (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            message TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS google_admin_connections (
            user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
            admin_email TEXT NOT NULL,
            refresh_token TEXT NOT NULL,
            connected_at TEXT NOT NULL,
            last_sync_at TEXT
        );
        CREATE TABLE IF NOT EXISTS google_oauth_states (
            state TEXT PRIMARY KEY,
            user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            code_verifier TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS google_grants (
            user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            user_email TEXT NOT NULL,
            client_id TEXT NOT NULL,
            app_name TEXT NOT NULL,
            baseline_scopes TEXT NOT NULL,
            current_scopes TEXT NOT NULL,
            last_event_at TEXT NOT NULL,
            revoked INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (user_id, user_email, client_id)
        );
        CREATE TABLE IF NOT EXISTS google_scope_requests (
            user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            event_key TEXT NOT NULL,
            user_email TEXT NOT NULL,
            client_id TEXT NOT NULL,
            app_name TEXT NOT NULL,
            requested_scopes TEXT NOT NULL,
            outside_baseline TEXT NOT NULL,
            requested_at TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'requested',
            PRIMARY KEY (user_id, event_key)
        );
        """
    )
    connection_columns = {
        row["name"]
        for row in conn.execute("PRAGMA table_info(google_admin_connections)")
    }
    if "admin_email" not in connection_columns:
        conn.execute(
            "ALTER TABLE google_admin_connections "
            "ADD COLUMN admin_email TEXT NOT NULL DEFAULT ''"
        )
    alert_columns = {
        row["name"] for row in conn.execute("PRAGMA table_info(alert_acks)")
    }
    if "fingerprint" not in alert_columns:
        conn.execute(
            "ALTER TABLE alert_acks ADD COLUMN fingerprint TEXT NOT NULL DEFAULT ''"
        )
    if "accepted" not in alert_columns:
        conn.execute(
            "ALTER TABLE alert_acks ADD COLUMN accepted INTEGER NOT NULL DEFAULT 0"
        )
    if "triggered_at" not in alert_columns:
        conn.execute(
            "ALTER TABLE alert_acks ADD COLUMN triggered_at TEXT NOT NULL DEFAULT ''"
        )
    request_columns = {
        row["name"] for row in conn.execute("PRAGMA table_info(google_scope_requests)")
    }
    if "outside_baseline" not in request_columns:
        conn.execute(
            "ALTER TABLE google_scope_requests "
            "ADD COLUMN outside_baseline TEXT NOT NULL DEFAULT '[]'"
        )
    oauth_state_columns = {
        row["name"] for row in conn.execute("PRAGMA table_info(google_oauth_states)")
    }
    if "code_verifier" not in oauth_state_columns:
        conn.execute(
            "ALTER TABLE google_oauth_states "
            "ADD COLUMN code_verifier TEXT NOT NULL DEFAULT ''"
        )
    user_columns = {
        row["name"] for row in conn.execute("PRAGMA table_info(users)")
    }
    if "is_demo" not in user_columns:
        conn.execute(
            "ALTER TABLE users ADD COLUMN is_demo INTEGER NOT NULL DEFAULT 0"
        )
        demo_ids = ("alex", "priya", "jordan")
        placeholders = ", ".join("?" for _ in demo_ids)
        conn.execute(
            f"UPDATE users SET is_demo = 1 WHERE id IN ({placeholders})",
            demo_ids,
        )
        conn.execute(
            "DELETE FROM apps WHERE user_id NOT IN "
            "(SELECT id FROM users WHERE is_demo = 1)"
        )
        conn.execute(
            "DELETE FROM alert_acks WHERE user_id NOT IN "
            "(SELECT id FROM users WHERE is_demo = 1)"
        )
    conn.commit()


def seed_catalog() -> dict[str, list[ConnectedApp]]:
    now = utc_now()
    return {
        "alex": [
            ConnectedApp(
                id="cal-sync",
                name="CalSync Pro",
                vendor="Nova Labs",
                description="Reads calendars to find meeting times. Should never need mailbox or Drive.",
                connected_at=now,
                baseline_scopes=["openid", "email", "calendar.readonly"],
                current_scopes=["openid", "email", "calendar.readonly"],
            ),
            ConnectedApp(
                id="focus-notes",
                name="FocusNotes",
                vendor="Quietloop",
                description="Saves meeting notes to a user-picked Drive file.",
                connected_at=now,
                baseline_scopes=["openid", "email", "drive.file"],
                current_scopes=["openid", "email", "drive.file"],
            ),
            ConnectedApp(
                id="mail-sort",
                name="MailSort Lite",
                vendor="Inboxly",
                description="Labels inbound mail. Started with read-only mailbox access.",
                connected_at=now,
                baseline_scopes=["openid", "email", "mail.read"],
                current_scopes=["openid", "email", "mail.read"],
            ),
        ],
        "priya": [
            ConnectedApp(
                id="code-review",
                name="PR Lens",
                vendor="ForgeByte",
                description="Comments on pull requests using read-only repository status.",
                connected_at=now,
                baseline_scopes=["openid", "read:user", "repo:status"],
                current_scopes=["openid", "read:user", "repo:status"],
            ),
            ConnectedApp(
                id="slack-bridge",
                name="TeamPulse Bridge",
                vendor="Pulseware",
                description="Posts standup summaries into a Slack-compatible workspace.",
                connected_at=now,
                baseline_scopes=["openid", "profile", "chat:write", "channels:history"],
                current_scopes=["openid", "profile", "chat:write", "channels:history"],
            ),
            ConnectedApp(
                id="deploy-bot",
                name="DeployBot",
                vendor="Shipyard",
                description="Reads CI status. A full repo grant would be a serious expansion.",
                connected_at=now,
                baseline_scopes=["openid", "repo:status"],
                current_scopes=["openid", "repo:status"],
            ),
        ],
        "jordan": [
            ConnectedApp(
                id="crm-connect",
                name="CRM Connect",
                vendor="QuotaCloud",
                description="Syncs contacts into the CRM. Mail-send would be unexpected.",
                connected_at=now,
                baseline_scopes=["openid", "profile", "contacts.readonly"],
                current_scopes=["openid", "profile", "contacts.readonly"],
            ),
            ConnectedApp(
                id="zoom-notes",
                name="ZoomNotes",
                vendor="Meetly",
                description="Stores call recaps in a single Drive file.",
                connected_at=now,
                baseline_scopes=["openid", "email", "drive.file"],
                current_scopes=["openid", "email", "drive.file"],
            ),
            ConnectedApp(
                id="invoice-grab",
                name="InvoiceGrab",
                vendor="Ledgerbee",
                description="Attaches invoices the user picks. Full Drive is out of policy.",
                connected_at=now,
                baseline_scopes=["openid", "email", "drive.file"],
                current_scopes=["openid", "email", "drive.file"],
            ),
        ],
    }


def upsert_app(conn: sqlite3.Connection, user_id: str, app: ConnectedApp) -> None:
    conn.execute(
        """
        INSERT INTO apps (
            user_id, app_id, name, vendor, description, connected_at,
            baseline_scopes, current_scopes, revoked, watched
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(user_id, app_id) DO UPDATE SET
            name=excluded.name,
            vendor=excluded.vendor,
            description=excluded.description
        """,
        (
            user_id,
            app.id,
            app.name,
            app.vendor,
            app.description,
            app.connected_at,
            json.dumps(app.baseline_scopes),
            json.dumps(app.current_scopes),
            int(app.revoked),
            int(app.watched),
        ),
    )


def seed_database() -> None:
    """Sync bootstrap users and fill missing demo apps without resetting user data."""
    users = load_user_file()
    catalog = seed_catalog()
    with db() as conn:
        init_schema(conn)
        for user in users:
            conn.execute(
                """
                INSERT INTO users (id, username, password, display_name, role, theme, story)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    username=excluded.username,
                    password=excluded.password,
                    display_name=excluded.display_name,
                    role=excluded.role,
                    story=excluded.story
                """,
                (
                    user["id"],
                    user["username"],
                    user["password"],
                    user["display_name"],
                    user["role"],
                    user.get("theme", "dark"),
                    user.get("story", ""),
                ),
            )
            conn.execute("UPDATE users SET is_demo = 1 WHERE id = ?", (user["id"],))
            for app in catalog.get(user["id"], []):
                upsert_app(conn, user["id"], app)
        conn.commit()


def row_to_app(row: sqlite3.Row) -> ConnectedApp:
    return ConnectedApp(
        id=row["app_id"],
        name=row["name"],
        vendor=row["vendor"],
        description=row["description"],
        connected_at=row["connected_at"],
        baseline_scopes=json.loads(row["baseline_scopes"]),
        current_scopes=json.loads(row["current_scopes"]),
        revoked=bool(row["revoked"]),
        watched=bool(row["watched"]),
    )


def fetch_apps(conn: sqlite3.Connection, user_id: str) -> list[ConnectedApp]:
    rows = conn.execute(
        "SELECT * FROM apps WHERE user_id = ? ORDER BY name",
        (user_id,),
    ).fetchall()
    return [row_to_app(r) for r in rows]


def fetch_app(conn: sqlite3.Connection, user_id: str, app_id: str) -> ConnectedApp | None:
    row = conn.execute(
        "SELECT * FROM apps WHERE user_id = ? AND app_id = ?",
        (user_id, app_id),
    ).fetchone()
    return row_to_app(row) if row else None


def save_app(conn: sqlite3.Connection, user_id: str, app: ConnectedApp) -> None:
    conn.execute(
        """
        UPDATE apps SET baseline_scopes=?, current_scopes=?, revoked=?, watched=?
        WHERE user_id=? AND app_id=?
        """,
        (
            json.dumps(app.baseline_scopes),
            json.dumps(app.current_scopes),
            int(app.revoked),
            int(app.watched),
            user_id,
            app.id,
        ),
    )


def log_activity(conn: sqlite3.Connection, user_id: str, message: str) -> None:
    conn.execute(
        "INSERT INTO activity (user_id, message, created_at) VALUES (?, ?, ?)",
        (user_id, message, utc_now()),
    )


def user_from_row(row: sqlite3.Row) -> UserPublic:
    return UserPublic(
        id=row["id"],
        username=row["username"],
        display_name=row["display_name"],
        role=row["role"],
        theme=row["theme"],
        story=row["story"],
        is_demo=bool(row["is_demo"]),
    )


def require_demo_user(user: UserPublic) -> None:
    if not user.is_demo:
        raise HTTPException(
            status_code=403,
            detail="This mock action is available only to built-in demo accounts",
        )


# ---------------------------------------------------------------------------
# Diff engine
# ---------------------------------------------------------------------------


def risk_score(report_like: dict) -> int:
    added = report_like.get("added_scopes", [])
    score = 0
    for item in added:
        risk = item.risk if hasattr(item, "risk") else item["risk"]
        score += {"Low": 10, "Medium": 25, "High": 45}[risk]
    if report_like.get("revoked"):
        return 0
    return min(100, score)


def diff_app(app: ConnectedApp) -> DriftReport:
    baseline = set(app.baseline_scopes)
    current = set(app.current_scopes)
    added = sorted(current - baseline)
    removed = sorted(baseline - current)
    added_diffs = [ScopeDiff(scope=s, risk=classify_scope(s)) for s in added]
    high_added = [d for d in added_diffs if d.risk == "High"]
    medium_added = [d for d in added_diffs if d.risk == "Medium"]

    if app.revoked:
        overall: Literal["Safe", "Low", "Medium", "High"] = "Safe"
        message = None
        drift = False
    elif high_added:
        overall = "High"
        drift = True
        names = ", ".join(d.scope for d in high_added)
        message = (
            f"{app.name} silently gained high-risk scope(s): {names}. "
            "This looks like permission drift — review and revoke if unexpected."
        )
    elif medium_added:
        overall = "Medium"
        drift = True
        names = ", ".join(d.scope for d in medium_added)
        message = f"{app.name} added medium-risk scope(s): {names}."
    elif added:
        overall = "Low"
        drift = True
        names = ", ".join(d.scope for d in added_diffs)
        message = f"{app.name} added low-risk scope(s): {names}."
    else:
        overall = "Safe"
        drift = False
        message = None

    report = DriftReport(
        app_id=app.id,
        app_name=app.name,
        vendor=app.vendor,
        description=app.description,
        revoked=app.revoked,
        watched=app.watched,
        baseline_scopes=sorted(baseline),
        current_scopes=sorted(current),
        added_scopes=added_diffs,
        removed_scopes=removed,
        drift_detected=drift,
        overall_risk=overall,
        alert_message=message,
        risk_score=0,
    )
    report.risk_score = risk_score(report.model_dump())
    return report


def alerts_for(conn: sqlite3.Connection, user_id: str, apps: list[ConnectedApp]) -> list[Alert]:
    states = {
        row["app_id"]: row
        for row in conn.execute(
            "SELECT app_id, acknowledged, accepted, fingerprint, triggered_at "
            "FROM alert_acks WHERE user_id = ?",
            (user_id,),
        ).fetchall()
    }
    out: list[Alert] = []
    for app in apps:
        report = diff_app(app)
        if not report.drift_detected or not report.added_scopes:
            conn.execute(
                "DELETE FROM alert_acks WHERE user_id = ? AND app_id = ?",
                (user_id, app.id),
            )
            continue
        fingerprint = json.dumps(
            sorted(diff.scope for diff in report.added_scopes),
            separators=(",", ":"),
        )
        state = states.get(app.id)
        if state is None or state["fingerprint"] != fingerprint:
            triggered_at = utc_now()
            conn.execute(
                """
                INSERT INTO alert_acks (
                    user_id, app_id, acknowledged, accepted, fingerprint, triggered_at
                ) VALUES (?, ?, 0, 0, ?, ?)
                ON CONFLICT(user_id, app_id) DO UPDATE SET
                    acknowledged = 0,
                    accepted = 0,
                    fingerprint = excluded.fingerprint,
                    triggered_at = excluded.triggered_at
                """,
                (user_id, app.id, fingerprint, triggered_at),
            )
            acknowledged = False
            accepted = False
        else:
            triggered_at = state["triggered_at"]
            acknowledged = bool(state["acknowledged"])
            accepted = bool(state["accepted"])
        severity = report.overall_risk if report.overall_risk != "Safe" else "Low"
        out.append(
            Alert(
                id=f"alert-{user_id}-{app.id}",
                app_id=app.id,
                app_name=app.name,
                severity=severity,  # type: ignore[arg-type]
                added_scopes=report.added_scopes,
                message=report.alert_message or f"Drift detected on {app.name}",
                triggered_at=triggered_at,
                acknowledged=acknowledged,
                accepted=accepted,
            )
        )
    return sorted(out, key=lambda a: DRIFT_RISK_RANK[a.severity], reverse=True)


def reports_for(
    conn: sqlite3.Connection, user_id: str, apps: list[ConnectedApp]
) -> list[DriftReport]:
    alerts = {alert.app_id: alert for alert in alerts_for(conn, user_id, apps)}
    reports = []
    for app in apps:
        report = diff_app(app)
        alert = alerts.get(app.id)
        report.drift_accepted = bool(alert and alert.accepted)
        reports.append(report)
    return reports


def simulate_on(app: ConnectedApp, extra_scopes: list[str] | None) -> ConnectedApp:
    if app.revoked:
        raise ValueError(f"{app.id} is revoked; reconnect before simulating drift")
    additions = extra_scopes or DEFAULT_DRIFT.get(app.id, ["gmail.readonly"])
    app.current_scopes = list(dict.fromkeys([*app.current_scopes, *additions]))
    return app


# ---------------------------------------------------------------------------
# Auth
# ---------------------------------------------------------------------------


def get_session_user(request: Request) -> UserPublic:
    token = request_session_token(request)
    if not token:
        raise HTTPException(status_code=401, detail="Sign in required")
    cutoff = (
        datetime.now(timezone.utc) - timedelta(seconds=SESSION_TTL_SECONDS)
    ).isoformat(timespec="seconds")
    with db() as conn:
        conn.execute("DELETE FROM sessions WHERE created_at < ?", (cutoff,))
        row = conn.execute(
            """
            SELECT u.* FROM sessions s
            JOIN users u ON u.id = s.user_id
            WHERE s.token = ? AND s.created_at >= ?
            """,
            (token, cutoff),
        ).fetchone()
    if row is None:
        raise HTTPException(status_code=401, detail="Session expired. Sign in again.")
    return user_from_row(row)


def request_session_token(request: Request) -> str | None:
    token = request.cookies.get(SESSION_COOKIE)
    if token:
        return token
    auth = request.headers.get("Authorization", "")
    if auth.lower().startswith("bearer "):
        return auth.split(" ", 1)[1].strip() or None
    return None


def session_cookie_secure() -> bool:
    return os.environ.get("SESSION_COOKIE_SECURE", "").strip().lower() in {
        "1",
        "true",
        "yes",
    }


CurrentUser = Annotated[UserPublic, Depends(get_session_user)]


def google_token_cipher() -> Fernet:
    key = os.environ.get("GOOGLE_TOKEN_ENCRYPTION_KEY", "")
    if not key:
        raise HTTPException(
            status_code=503,
            detail="Google refresh-token encryption is not configured on the server",
        )
    try:
        return Fernet(key.encode("ascii"))
    except (ValueError, UnicodeEncodeError) as exc:
        raise HTTPException(
            status_code=503,
            detail="Google refresh-token encryption key is invalid",
        ) from exc


def encrypt_google_refresh_token(token: str) -> str:
    encrypted = google_token_cipher().encrypt(token.encode("utf-8")).decode("ascii")
    return f"{ENCRYPTED_TOKEN_PREFIX}{encrypted}"


def google_refresh_token_for_user(user_id: str) -> str:
    with db() as conn:
        row = conn.execute(
            "SELECT refresh_token FROM google_admin_connections WHERE user_id = ?",
            (user_id,),
        ).fetchone()
        if row is None:
            raise HTTPException(
                status_code=409, detail="Connect a Google Workspace admin first"
            )
        stored_token = row["refresh_token"]
        cipher = google_token_cipher()
        if stored_token.startswith(ENCRYPTED_TOKEN_PREFIX):
            try:
                return cipher.decrypt(
                    stored_token[len(ENCRYPTED_TOKEN_PREFIX) :].encode("ascii")
                ).decode("utf-8")
            except (InvalidToken, UnicodeError, ValueError) as exc:
                raise HTTPException(
                    status_code=503,
                    detail="Stored Google refresh token cannot be decrypted; reconnect Google",
                ) from exc
        token = stored_token
        encrypted = (
            f"{ENCRYPTED_TOKEN_PREFIX}"
            f"{cipher.encrypt(token.encode('utf-8')).decode('ascii')}"
        )
        conn.execute(
            "UPDATE google_admin_connections SET refresh_token = ? WHERE user_id = ?",
            (encrypted, user_id),
        )
        conn.commit()
        return token


def google_oauth_configured() -> bool:
    redirect_uri = os.environ.get("GOOGLE_REDIRECT_URI", "")
    if redirect_uri != redirect_uri.strip() or any(
        ord(character) < 32 for character in redirect_uri
    ):
        return False
    credentials = [
        os.environ.get("GOOGLE_CLIENT_ID", ""),
        os.environ.get("GOOGLE_CLIENT_SECRET", ""),
        os.environ.get("GOOGLE_TOKEN_ENCRYPTION_KEY", ""),
    ]
    if any(
        not value.strip()
        or value != value.strip()
        or any(ord(character) < 32 for character in value)
        for value in credentials
    ):
        return False
    try:
        google_token_cipher()
    except HTTPException:
        return False
    try:
        parsed = urlsplit(redirect_uri)
        port = parsed.port
    except ValueError:
        return False
    is_loopback = parsed.hostname in {"localhost", "127.0.0.1", "::1"}
    redirect_is_safe = (
        parsed.scheme == "https"
        or (parsed.scheme == "http" and is_loopback)
    ) and (
        bool(parsed.hostname)
        and parsed.path == "/api/google-workspace/callback"
        and not parsed.username
        and not parsed.password
        and not parsed.query
        and not parsed.fragment
        and (port is None or 1 <= port <= 65535)
    )
    return redirect_is_safe


def google_redirect_uri() -> str:
    if not google_oauth_configured():
        raise HTTPException(
            status_code=503,
            detail="Google OAuth credentials or redirect URI are invalid",
        )
    return os.environ["GOOGLE_REDIRECT_URI"].strip()


def google_http_json(
    url: str, *, form: dict[str, str] | None = None, access_token: str | None = None
) -> dict:
    headers = {"Accept": "application/json"}
    data = None
    if form is not None:
        data = urlencode(form).encode("utf-8")
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    if access_token:
        headers["Authorization"] = f"Bearer {access_token}"
    request = UrlRequest(url, data=data, headers=headers)
    try:
        with urlopen(request, timeout=20) as response:
            response_body = response.read()
    except HTTPError as exc:
        try:
            error = json.loads(exc.read().decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            error = {}
        if not isinstance(error, dict):
            error = {}
        error_body = error.get("error")
        error_detail = (
            error_body.get("message")
            if isinstance(error_body, dict)
            else error_body if isinstance(error_body, str) else None
        )
        detail = error.get("error_description") or error_detail
        raise HTTPException(
            status_code=502,
            detail=detail or "Google rejected the Workspace audit request",
        ) from exc
    except (URLError, TimeoutError) as exc:
        raise HTTPException(
            status_code=502, detail="Could not reach Google Workspace services"
        ) from exc
    try:
        payload = json.loads(response_body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HTTPException(
            status_code=502, detail="Google returned an invalid JSON response"
        ) from exc
    if not isinstance(payload, dict):
        raise HTTPException(status_code=502, detail="Google returned an invalid response")
    return payload


def google_refresh_access_token(user_id: str) -> str:
    if not google_oauth_configured():
        raise HTTPException(
            status_code=503, detail="Google OAuth is not configured on the server"
        )
    refresh_token = google_refresh_token_for_user(user_id)
    payload = google_http_json(
        GOOGLE_TOKEN_URL,
        form={
            "client_id": os.environ["GOOGLE_CLIENT_ID"],
            "client_secret": os.environ["GOOGLE_CLIENT_SECRET"],
            "refresh_token": refresh_token,
            "grant_type": "refresh_token",
        },
    )
    token = payload.get("access_token")
    if not isinstance(token, str) or not token:
        raise HTTPException(status_code=502, detail="Google did not return an access token")
    return token


def google_event_parameters(event: dict) -> dict[str, object]:
    result: dict[str, object] = {}
    for parameter in event.get("parameters", []):
        name = parameter.get("name")
        if not isinstance(name, str):
            continue
        value = parameter.get("value", {})
        if isinstance(value, dict):
            result[name.lower()] = (
                value.get("stringValue")
                or value.get("intValue")
                or value.get("boolValue")
                or value.get("multiValue")
                or value.get("multiValueStr")
            )
        else:
            result[name.lower()] = value
    return result


def google_event_scopes(parameters: dict[str, object]) -> list[str]:
    raw: list[str] = []
    for key in ("scope", "scopes"):
        value = parameters.get(key)
        if isinstance(value, str):
            raw.extend(value.replace(",", " ").split())
        elif isinstance(value, list):
            raw.extend(str(scope) for scope in value if scope)
    return sorted(set(raw))


def google_token_audit_events(access_token: str, start_time: str) -> list[dict]:
    events: list[dict] = []
    for event_name in ("request", "authorize", "deny", "revoke"):
        page_token: str | None = None
        while True:
            query = {
                "eventName": event_name,
                "maxResults": "1000",
                "startTime": start_time,
            }
            if page_token:
                query["pageToken"] = page_token
            payload = google_http_json(
                f"{GOOGLE_REPORTS_URL}?{urlencode(query)}", access_token=access_token
            )
            for activity in payload.get("items", []):
                activity_id = activity.get("id", {})
                timestamp = activity_id.get("time")
                actor = activity.get("actor", {})
                for event in activity.get("events", []):
                    if event.get("name") == event_name and isinstance(timestamp, str):
                        events.append(
                            {
                                "timestamp": timestamp,
                                "actor_email": actor.get("email", ""),
                                "user_key": activity_id.get("userKey", ""),
                                "event_id": str(
                                    f"{event_name}:{activity_id.get('uniqueQualifier')}"
                                    if activity_id.get("uniqueQualifier")
                                    else f"{event_name}:{timestamp}"
                                ),
                                "name": event_name,
                                "parameters": google_event_parameters(event),
                            }
                        )
            page_token = payload.get("nextPageToken")
            if not page_token:
                break
    return sorted(events, key=lambda event: event["timestamp"])


def google_grant_reports(conn: sqlite3.Connection, user_id: str) -> list[GoogleGrantReport]:
    rows = conn.execute(
        """
        SELECT * FROM google_grants
        WHERE user_id = ?
        ORDER BY user_email, app_name
        """,
        (user_id,),
    ).fetchall()
    reports: list[GoogleGrantReport] = []
    for row in rows:
        baseline = json.loads(row["baseline_scopes"])
        current = json.loads(row["current_scopes"])
        added = sorted(set(current) - set(baseline))
        removed = sorted(set(baseline) - set(current))
        revoked = bool(row["revoked"])
        diffs = [ScopeDiff(scope=scope, risk=classify_scope(scope)) for scope in added]
        risks = {diff.risk for diff in diffs}
        overall: Literal["Safe", "Low", "Medium", "High"] = "Safe"
        if not revoked:
            if "High" in risks:
                overall = "High"
            elif "Medium" in risks:
                overall = "Medium"
            elif added:
                overall = "Low"
        reports.append(
            GoogleGrantReport(
                user_email=row["user_email"],
                client_id=row["client_id"],
                app_name=row["app_name"],
                baseline_scopes=baseline,
                current_scopes=current,
                added_scopes=diffs,
                removed_scopes=removed,
                drift_detected=bool(added) and not revoked,
                overall_risk=overall,
                last_event_at=row["last_event_at"],
                revoked=revoked,
            )
        )
    return reports


def google_scope_request_reports(
    conn: sqlite3.Connection, user_id: str
) -> list[GoogleScopeRequest]:
    rows = conn.execute(
        """
        SELECT * FROM google_scope_requests
        WHERE user_id = ?
        ORDER BY requested_at DESC
        LIMIT 100
        """,
        (user_id,),
    ).fetchall()
    reports: list[GoogleScopeRequest] = []
    for row in rows:
        requested = json.loads(row["requested_scopes"])
        outside_baseline = json.loads(row["outside_baseline"])
        reports.append(
            GoogleScopeRequest(
                user_email=row["user_email"],
                client_id=row["client_id"],
                app_name=row["app_name"],
                requested_scopes=[
                    ScopeDiff(scope=scope, risk=classify_scope(scope))
                    for scope in requested
                ],
                added_scopes=[
                    ScopeDiff(scope=scope, risk=classify_scope(scope))
                    for scope in outside_baseline
                ],
                status=row["status"],
                requested_at=row["requested_at"],
            )
        )
    return reports


def sync_google_token_audit(user_id: str) -> dict[str, int]:
    with db() as conn:
        connection = conn.execute(
            "SELECT last_sync_at FROM google_admin_connections WHERE user_id = ?",
            (user_id,),
        ).fetchone()
    if connection is None:
        raise HTTPException(status_code=409, detail="Connect a Google Workspace admin first")

    now = datetime.now(timezone.utc)
    earliest = now.replace(microsecond=0) - timedelta(
        days=GOOGLE_LOG_LOOKBACK_DAYS - 1
    )
    if connection["last_sync_at"]:
        last_sync = datetime.fromisoformat(connection["last_sync_at"])
        start = max(
            last_sync.replace(microsecond=0)
            - timedelta(hours=GOOGLE_SYNC_OVERLAP_HOURS),
            earliest,
        )
    else:
        start = earliest
    access_token = google_refresh_access_token(user_id)
    events = google_token_audit_events(
        access_token, start.isoformat(timespec="seconds").replace("+00:00", "Z")
    )

    processed = 0
    skipped = 0
    with db() as conn:
        for event in events:
            parameters = event["parameters"]
            client_id = parameters.get("client_id")
            user_email = (
                parameters.get("user_email")
                or parameters.get("email")
                or event.get("user_key")
                or event.get("actor_email")
            )
            app_name = parameters.get("app_name")
            if not isinstance(client_id, str) or not client_id or not isinstance(
                user_email, str
            ) or not user_email:
                skipped += 1
                continue
            app_name = app_name if isinstance(app_name, str) and app_name else client_id
            existing = conn.execute(
                """
                SELECT baseline_scopes, current_scopes, revoked FROM google_grants
                WHERE user_id = ? AND user_email = ? AND client_id = ?
                """,
                (user_id, user_email, client_id),
            ).fetchone()
            if event["name"] in ("request", "deny"):
                scopes = google_event_scopes(parameters)
                if not scopes:
                    skipped += 1
                    continue
                if event["name"] == "request":
                    baseline = (
                        set(json.loads(existing["baseline_scopes"]))
                        if existing
                        else set()
                    )
                    conn.execute(
                        """
                        INSERT OR IGNORE INTO google_scope_requests (
                            user_id, event_key, user_email, client_id, app_name,
                            requested_scopes, outside_baseline, requested_at, status
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'requested')
                        """,
                        (
                            user_id,
                            event.get("event_id")
                            or f"request:{event['timestamp']}:{client_id}",
                            user_email,
                            client_id,
                            app_name,
                            json.dumps(scopes),
                            json.dumps(sorted(set(scopes) - baseline)),
                            event["timestamp"],
                        ),
                    )
                else:
                    pending = conn.execute(
                        """
                        SELECT event_key, requested_scopes FROM google_scope_requests
                        WHERE user_id = ? AND user_email = ? AND client_id = ?
                          AND status IN ('requested', 'partially_approved')
                        ORDER BY requested_at DESC
                        """,
                        (user_id, user_email, client_id),
                    ).fetchall()
                    matched = False
                    for request_row in pending:
                        requested = set(json.loads(request_row["requested_scopes"]))
                        if requested.intersection(scopes):
                            matched = True
                            conn.execute(
                                """
                                UPDATE google_scope_requests SET status = 'denied'
                                WHERE user_id = ? AND event_key = ?
                                """,
                                (user_id, request_row["event_key"]),
                            )
                            break
                    if not matched:
                        baseline = (
                            set(json.loads(existing["baseline_scopes"]))
                            if existing
                            else set()
                        )
                        conn.execute(
                            """
                            INSERT OR IGNORE INTO google_scope_requests (
                                user_id, event_key, user_email, client_id, app_name,
                                requested_scopes, outside_baseline, requested_at, status
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'denied')
                            """,
                            (
                                user_id,
                                event.get("event_id")
                                or f"deny:{event['timestamp']}:{client_id}",
                                user_email,
                                client_id,
                                app_name,
                                json.dumps(scopes),
                                json.dumps(sorted(set(scopes) - baseline)),
                                event["timestamp"],
                            ),
                        )
                processed += 1
                continue
            if event["name"] == "authorize":
                scopes = google_event_scopes(parameters)
                if not scopes:
                    skipped += 1
                    continue
                pending = conn.execute(
                    """
                    SELECT event_key, requested_scopes FROM google_scope_requests
                    WHERE user_id = ? AND user_email = ? AND client_id = ?
                      AND status IN ('requested', 'partially_approved')
                    """,
                    (user_id, user_email, client_id),
                ).fetchall()
                granted_scopes = set(scopes)
                if existing and not existing["revoked"]:
                    granted_scopes.update(json.loads(existing["current_scopes"]))
                for request_row in pending:
                    requested_scopes = set(json.loads(request_row["requested_scopes"]))
                    approved = requested_scopes.intersection(granted_scopes)
                    if approved == requested_scopes:
                        conn.execute(
                            """
                            UPDATE google_scope_requests SET status = 'approved'
                            WHERE user_id = ? AND event_key = ?
                            """,
                            (user_id, request_row["event_key"]),
                        )
                    elif approved:
                        conn.execute(
                            """
                            UPDATE google_scope_requests
                            SET status = 'partially_approved'
                            WHERE user_id = ? AND event_key = ?
                            """,
                            (user_id, request_row["event_key"]),
                        )
                baseline = (
                    json.loads(existing["baseline_scopes"])
                    if existing and not existing["revoked"]
                    else scopes
                )
                current_scopes = (
                    sorted(set(json.loads(existing["current_scopes"])) | set(scopes))
                    if existing and not existing["revoked"]
                    else scopes
                )
                conn.execute(
                    """
                    INSERT INTO google_grants (
                        user_id, user_email, client_id, app_name, baseline_scopes,
                        current_scopes, last_event_at, revoked
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, 0)
                    ON CONFLICT(user_id, user_email, client_id) DO UPDATE SET
                        app_name=excluded.app_name,
                        current_scopes=excluded.current_scopes,
                        last_event_at=excluded.last_event_at,
                        revoked=0
                    """,
                    (
                        user_id,
                        user_email,
                        client_id,
                        app_name,
                        json.dumps(baseline),
                        json.dumps(current_scopes),
                        event["timestamp"],
                    ),
                )
            elif existing:
                revoked_scopes = set(google_event_scopes(parameters))
                current_scopes = set(json.loads(existing["current_scopes"]))
                if revoked_scopes:
                    current_scopes.difference_update(revoked_scopes)
                else:
                    current_scopes.clear()
                conn.execute(
                    """
                    UPDATE google_grants SET current_scopes = ?,
                        last_event_at = ?, revoked = ?
                    WHERE user_id = ? AND user_email = ? AND client_id = ?
                    """,
                    (
                        json.dumps(sorted(current_scopes)),
                        event["timestamp"],
                        int(not current_scopes),
                        user_id,
                        user_email,
                        client_id,
                    ),
                )
            else:
                conn.execute(
                    """
                    INSERT INTO google_grants (
                        user_id, user_email, client_id, app_name, baseline_scopes,
                        current_scopes, last_event_at, revoked
                    ) VALUES (?, ?, ?, ?, '[]', '[]', ?, 1)
                    """,
                    (user_id, user_email, client_id, app_name, event["timestamp"]),
                )
            processed += 1
        conn.execute(
            "UPDATE google_admin_connections SET last_sync_at = ? WHERE user_id = ?",
            (utc_now(), user_id),
        )
        log_activity(
            conn,
            user_id,
            f"Synced Google Workspace OAuth audit logs ({processed} events)",
        )
        conn.commit()
    return {"processed": processed, "skipped": skipped}


# ---------------------------------------------------------------------------
# FastAPI
# ---------------------------------------------------------------------------


@asynccontextmanager
async def lifespan(_app: FastAPI):
    seed_database()
    yield


app = FastAPI(
    title="Cross-App Permission Drift Auditor",
    description="Detect silent OAuth scope expansion across connected third-party apps.",
    version="0.2.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://127.0.0.1:8000", "http://localhost:8000"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/api/google-workspace/status", response_model=GoogleWorkspaceStatus)
def google_workspace_status(user: CurrentUser) -> GoogleWorkspaceStatus:
    with db() as conn:
        row = conn.execute(
            """
            SELECT admin_email, connected_at, last_sync_at
            FROM google_admin_connections
            WHERE user_id = ?
            """,
            (user.id,),
        ).fetchone()
    return GoogleWorkspaceStatus(
        configured=google_oauth_configured(),
        connected=row is not None,
        admin_email=row["admin_email"] if row else None,
        connected_at=row["connected_at"] if row else None,
        last_sync_at=row["last_sync_at"] if row else None,
    )


@app.get("/api/google-workspace/connect")
def connect_google_workspace(user: CurrentUser) -> RedirectResponse:
    if not google_oauth_configured():
        raise HTTPException(
            status_code=503,
            detail="Google OAuth is not configured on the server",
        )
    state = secrets.token_urlsafe(32)
    code_verifier = secrets.token_urlsafe(64)
    code_challenge = base64.urlsafe_b64encode(
        hashlib.sha256(code_verifier.encode("ascii")).digest()
    ).rstrip(b"=").decode("ascii")
    with db() as conn:
        conn.execute(
            "DELETE FROM google_oauth_states WHERE created_at < ?",
            (
                (
                    datetime.now(timezone.utc)
                    - timedelta(seconds=GOOGLE_OAUTH_STATE_TTL_SECONDS)
                ).isoformat(timespec="seconds"),
            ),
        )
        conn.execute(
            """
            INSERT INTO google_oauth_states (state, user_id, code_verifier, created_at)
            VALUES (?, ?, ?, ?)
            """,
            (state, user.id, code_verifier, utc_now()),
        )
        conn.commit()
    query = urlencode(
        {
            "client_id": os.environ["GOOGLE_CLIENT_ID"],
            "redirect_uri": google_redirect_uri(),
            "response_type": "code",
            "scope": f"openid email {GOOGLE_REPORTS_SCOPE}",
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
            "access_type": "offline",
            "prompt": "consent",
            "state": state,
        }
    )
    return RedirectResponse(f"{GOOGLE_AUTH_URL}?{query}", status_code=303)


@app.get("/api/google-workspace/callback")
def google_workspace_callback(
    code: str | None = None,
    state: str | None = None,
    error: str | None = None,
) -> RedirectResponse:
    if not state:
        return RedirectResponse("/?google_error=missing_state", status_code=303)
    with db() as conn:
        state_row = conn.execute(
            """
            SELECT user_id, code_verifier FROM google_oauth_states
            WHERE state = ? AND created_at >= ?
            """,
            (
                state,
                (
                    datetime.now(timezone.utc)
                    - timedelta(seconds=GOOGLE_OAUTH_STATE_TTL_SECONDS)
                ).isoformat(timespec="seconds"),
            ),
        ).fetchone()
        conn.execute("DELETE FROM google_oauth_states WHERE state = ?", (state,))
        conn.commit()
    if state_row is None:
        return RedirectResponse("/?google_error=invalid_state", status_code=303)
    if error:
        return RedirectResponse("/?google_error=authorization_denied", status_code=303)
    if not code or not google_oauth_configured():
        return RedirectResponse("/?google_error=oauth_not_configured", status_code=303)
    try:
        payload = google_http_json(
            GOOGLE_TOKEN_URL,
            form={
                "client_id": os.environ["GOOGLE_CLIENT_ID"],
                "client_secret": os.environ["GOOGLE_CLIENT_SECRET"],
                "code": code,
                "grant_type": "authorization_code",
                "redirect_uri": google_redirect_uri(),
                **(
                    {"code_verifier": state_row["code_verifier"]}
                    if state_row["code_verifier"]
                    else {}
                ),
            },
        )
    except HTTPException:
        return RedirectResponse("/?google_error=token_exchange_failed", status_code=303)
    access_token = payload.get("access_token")
    if not isinstance(access_token, str) or not access_token:
        raise HTTPException(status_code=502, detail="Google did not return an access token")
    try:
        identity = google_http_json(GOOGLE_USERINFO_URL, access_token=access_token)
    except HTTPException:
        return RedirectResponse("/?google_error=identity_check_failed", status_code=303)
    admin_email = identity.get("email")
    email_verified = identity.get("email_verified", identity.get("verified_email"))
    if not isinstance(admin_email, str) or not admin_email or email_verified is not True:
        return RedirectResponse("/?google_error=identity_not_verified", status_code=303)
    refresh_token = payload.get("refresh_token")
    if not isinstance(refresh_token, str) or not refresh_token:
        try:
            refresh_token = google_refresh_token_for_user(state_row["user_id"])
        except HTTPException as exc:
            if exc.status_code == 409:
                return RedirectResponse(
                    "/?google_error=missing_refresh_token", status_code=303
                )
            raise
    with db() as conn:
        existing_connection = conn.execute(
            "SELECT admin_email FROM google_admin_connections WHERE user_id = ?",
            (state_row["user_id"],),
        ).fetchone()
        if existing_connection and existing_connection["admin_email"] != admin_email:
            return RedirectResponse(
                "/?google_error=different_admin_connected", status_code=303
            )
        conn.execute(
            """
            INSERT INTO google_admin_connections (
                user_id, admin_email, refresh_token, connected_at
            ) VALUES (?, ?, ?, ?)
            ON CONFLICT(user_id) DO UPDATE SET
                admin_email=excluded.admin_email,
                refresh_token=excluded.refresh_token,
                connected_at=excluded.connected_at
            """,
            (
                state_row["user_id"],
                admin_email,
                encrypt_google_refresh_token(refresh_token),
                utc_now(),
            ),
        )
        log_activity(conn, state_row["user_id"], "Connected Google Workspace OAuth audit")
        conn.commit()
    return RedirectResponse("/?google_connected=1", status_code=303)


@app.get(
    "/api/google-workspace/grants", response_model=list[GoogleGrantReport]
)
def google_workspace_grants(user: CurrentUser) -> list[GoogleGrantReport]:
    with db() as conn:
        return google_grant_reports(conn, user.id)


@app.get(
    "/api/google-workspace/requests", response_model=list[GoogleScopeRequest]
)
def google_workspace_requests(user: CurrentUser) -> list[GoogleScopeRequest]:
    with db() as conn:
        return google_scope_request_reports(conn, user.id)


@app.post("/api/google-workspace/sync")
def sync_google_workspace(user: CurrentUser) -> dict[str, object]:
    counts = sync_google_token_audit(user.id)
    with db() as conn:
        grants = google_grant_reports(conn, user.id)
        requests = google_scope_request_reports(conn, user.id)
        status = conn.execute(
            "SELECT last_sync_at FROM google_admin_connections WHERE user_id = ?",
            (user.id,),
        ).fetchone()
    return {
        **counts,
        "last_sync_at": status["last_sync_at"],
        "grants": [grant.model_dump() for grant in grants],
        "requests": [request.model_dump() for request in requests],
    }


@app.post("/api/google-workspace/baseline")
def save_google_workspace_baseline(user: CurrentUser) -> dict[str, int]:
    with db() as conn:
        rows = conn.execute(
            """
            SELECT user_email, client_id, current_scopes FROM google_grants
            WHERE user_id = ? AND revoked = 0
            """,
            (user.id,),
        ).fetchall()
        for row in rows:
            conn.execute(
                """
                UPDATE google_grants SET baseline_scopes = ?
                WHERE user_id = ? AND user_email = ? AND client_id = ?
                """,
                (
                    row["current_scopes"],
                    user.id,
                    row["user_email"],
                    row["client_id"],
                ),
            )
        log_activity(conn, user.id, "Saved a Google Workspace OAuth grant baseline")
        conn.commit()
    return {"saved": len(rows)}


@app.delete("/api/google-workspace/connection")
def disconnect_google_workspace(user: CurrentUser) -> dict[str, str]:
    with db() as conn:
        conn.execute(
            "DELETE FROM google_admin_connections WHERE user_id = ?", (user.id,)
        )
        conn.execute("DELETE FROM google_oauth_states WHERE user_id = ?", (user.id,))
        conn.execute("DELETE FROM google_grants WHERE user_id = ?", (user.id,))
        conn.execute(
            "DELETE FROM google_scope_requests WHERE user_id = ?", (user.id,)
        )
        log_activity(conn, user.id, "Disconnected Google Workspace and cleared audit data")
        conn.commit()
    return {"status": "disconnected"}


@app.get("/api/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "permission-drift-auditor"}


@app.get("/api/demo-accounts")
def demo_accounts() -> list[dict[str, str]]:
    """Public hint list for the login page (no passwords)."""
    return [
        {
            "username": u["username"],
            "display_name": u["display_name"],
            "role": u["role"],
            "story": u.get("story", ""),
        }
        for u in load_user_file()
    ]


@app.post("/api/users", response_model=LoginResponse, status_code=201)
def create_user(body: UserCreateRequest, response: Response) -> LoginResponse:
    username = body.username.strip().lower()
    display_name = body.display_name.strip()
    role = body.role.strip()
    if not username or not display_name or not role:
        raise HTTPException(
            status_code=422, detail="Username, display name, and role are required"
        )
    user_id = f"user-{secrets.token_hex(12)}"
    token = secrets.token_urlsafe(32)
    try:
        with db() as conn:
            conn.execute(
                """
                INSERT INTO users (
                    id, username, password, display_name, role, theme, story, is_demo
                ) VALUES (?, ?, ?, ?, ?, 'dark', '', 0)
                """,
                (
                    user_id,
                    username,
                    hash_password(body.password),
                    display_name,
                    role,
                ),
            )
            conn.execute(
                "INSERT INTO sessions (token, user_id, created_at) VALUES (?, ?, ?)",
                (token, user_id, utc_now()),
            )
            log_activity(conn, user_id, "Account created and signed in")
            row = conn.execute(
                "SELECT * FROM users WHERE id = ?", (user_id,)
            ).fetchone()
    except sqlite3.IntegrityError as exc:
        raise HTTPException(
            status_code=409, detail="That username is already registered"
        ) from exc
    response.set_cookie(
        SESSION_COOKIE,
        token,
        httponly=True,
        samesite="lax",
        path="/",
        max_age=SESSION_TTL_SECONDS,
        secure=session_cookie_secure(),
    )
    return LoginResponse(**user_from_row(row).model_dump(), session_token=token)


@app.post("/api/login", response_model=LoginResponse)
def login(body: LoginRequest, response: Response) -> LoginResponse:
    username = body.username.strip().lower()
    with db() as conn:
        row = conn.execute(
            "SELECT * FROM users WHERE lower(username) = ?",
            (username,),
        ).fetchone()
        if row is None or not verify_password(body.password, row["password"]):
            raise HTTPException(status_code=401, detail="Unknown user or wrong password")
        token = secrets.token_urlsafe(32)
        conn.execute(
            "INSERT INTO sessions (token, user_id, created_at) VALUES (?, ?, ?)",
            (token, row["id"], utc_now()),
        )
        log_activity(conn, row["id"], "Signed in")
        conn.commit()
    response.set_cookie(
        SESSION_COOKIE,
        token,
        httponly=True,
        samesite="lax",
        path="/",
        max_age=SESSION_TTL_SECONDS,
        secure=session_cookie_secure(),
    )
    public = user_from_row(row)
    return LoginResponse(**public.model_dump(), session_token=token)


@app.post("/api/logout")
def logout(request: Request, response: Response) -> dict[str, str]:
    token = request_session_token(request)
    if token:
        with db() as conn:
            conn.execute("DELETE FROM sessions WHERE token = ?", (token,))
            conn.commit()
    response.delete_cookie(
        SESSION_COOKIE,
        path="/",
        secure=session_cookie_secure(),
        httponly=True,
        samesite="lax",
    )
    return {"status": "signed_out"}


@app.get("/api/me", response_model=UserPublic)
def me(user: CurrentUser) -> UserPublic:
    return user


@app.post("/api/me/theme", response_model=UserPublic)
def set_theme(body: ThemeRequest, user: CurrentUser) -> UserPublic:
    with db() as conn:
        conn.execute("UPDATE users SET theme = ? WHERE id = ?", (body.theme, user.id))
        conn.commit()
        row = conn.execute("SELECT * FROM users WHERE id = ?", (user.id,)).fetchone()
    return user_from_row(row)


@app.get("/api/apps", response_model=list[DriftReport])
def list_apps(user: CurrentUser) -> list[DriftReport]:
    with db() as conn:
        return reports_for(conn, user.id, fetch_apps(conn, user.id))


@app.get("/api/apps/{app_id}", response_model=DriftReport)
def get_app(app_id: str, user: CurrentUser) -> DriftReport:
    with db() as conn:
        target = fetch_app(conn, user.id, app_id)
        if target is None:
            raise HTTPException(status_code=404, detail=f"Unknown app: {app_id}")
        return reports_for(conn, user.id, [target])[0]


@app.get("/api/baseline")
def get_baseline(user: CurrentUser) -> dict[str, list[str]]:
    with db() as conn:
        apps = fetch_apps(conn, user.id)
    return {a.id: list(a.baseline_scopes) for a in apps if not a.revoked}


@app.post("/api/baseline")
def post_baseline(user: CurrentUser) -> dict[str, object]:
    require_demo_user(user)
    with db() as conn:
        apps = fetch_apps(conn, user.id)
        snapshot: dict[str, list[str]] = {}
        for app in apps:
            if app.revoked:
                continue
            app.baseline_scopes = list(app.current_scopes)
            save_app(conn, user.id, app)
            snapshot[app.id] = list(app.current_scopes)
        log_activity(conn, user.id, "Saved a new permission baseline")
        conn.commit()
        alerts = alerts_for(conn, user.id, fetch_apps(conn, user.id))
    return {"saved": True, "baseline": snapshot, "active_alerts": len(alerts)}


@app.post("/api/simulate-drift", response_model=DriftReport)
def post_simulate_drift(user: CurrentUser, body: SimulateRequest | None = None) -> DriftReport:
    require_demo_user(user)
    payload = body or SimulateRequest()
    with db() as conn:
        apps = fetch_apps(conn, user.id)
        target_id = payload.app_id or (apps[0].id if apps else None)
        if not target_id:
            raise HTTPException(status_code=404, detail="No apps connected")
        app = fetch_app(conn, user.id, target_id)
        if app is None:
            raise HTTPException(status_code=404, detail=f"Unknown app: {target_id}")
        try:
            simulate_on(app, payload.extra_scopes)
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        save_app(conn, user.id, app)
        log_activity(conn, user.id, f"Simulated silent drift on {app.name}")
        conn.commit()
        return reports_for(conn, user.id, [app])[0]


@app.post("/api/simulate-drift/all")
def post_simulate_all(user: CurrentUser) -> list[DriftReport]:
    require_demo_user(user)
    with db() as conn:
        apps = fetch_apps(conn, user.id)
        for app in apps:
            if app.revoked:
                continue
            simulate_on(app, None)
            save_app(conn, user.id, app)
        log_activity(conn, user.id, "Simulated silent drift on all connected apps")
        conn.commit()
        return reports_for(conn, user.id, fetch_apps(conn, user.id))


@app.get("/api/alerts", response_model=list[Alert])
def list_alerts(user: CurrentUser, include_acknowledged: bool = False) -> list[Alert]:
    with db() as conn:
        alerts = alerts_for(conn, user.id, fetch_apps(conn, user.id))
    if include_acknowledged:
        return alerts
    return [a for a in alerts if not a.acknowledged]


@app.post("/api/alerts/{app_id}/ack")
def ack_alert(app_id: str, user: CurrentUser) -> dict[str, str]:
    with db() as conn:
        target = fetch_app(conn, user.id, app_id)
        if target is None:
            raise HTTPException(status_code=404, detail=f"Unknown app: {app_id}")
        report = diff_app(target)
        if not report.drift_detected:
            raise HTTPException(status_code=409, detail="No active drift alert for this app")
        alerts_for(conn, user.id, [target])
        conn.execute(
            "UPDATE alert_acks SET acknowledged = 1 WHERE user_id = ? AND app_id = ?",
            (user.id, app_id),
        )
        log_activity(conn, user.id, f"Acknowledged drift alert for {app_id}")
        conn.commit()
    return {"status": "acknowledged"}


@app.post("/api/apps/{app_id}/accept-drift")
def accept_app_drift(app_id: str, user: CurrentUser) -> dict[str, str]:
    with db() as conn:
        target = fetch_app(conn, user.id, app_id)
        if target is None:
            raise HTTPException(status_code=404, detail=f"Unknown app: {app_id}")
        if not diff_app(target).drift_detected:
            raise HTTPException(status_code=409, detail="No active drift to accept")
        alerts_for(conn, user.id, [target])
        conn.execute(
            "UPDATE alert_acks SET accepted = 1 WHERE user_id = ? AND app_id = ?",
            (user.id, app_id),
        )
        log_activity(conn, user.id, f"Accepted permission drift for {target.name}")
        conn.commit()
    return {"status": "accepted"}


@app.delete("/api/apps/{app_id}/accept-drift")
def unaccept_app_drift(app_id: str, user: CurrentUser) -> dict[str, str]:
    with db() as conn:
        target = fetch_app(conn, user.id, app_id)
        if target is None:
            raise HTTPException(status_code=404, detail=f"Unknown app: {app_id}")
        if not diff_app(target).drift_detected:
            raise HTTPException(status_code=409, detail="No active drift to update")
        alerts_for(conn, user.id, [target])
        conn.execute(
            "UPDATE alert_acks SET accepted = 0 WHERE user_id = ? AND app_id = ?",
            (user.id, app_id),
        )
        log_activity(conn, user.id, f"Removed drift acceptance for {target.name}")
        conn.commit()
    return {"status": "not_accepted"}


@app.post("/api/apps/{app_id}/revoke")
def revoke_app(app_id: str, user: CurrentUser) -> DriftReport:
    with db() as conn:
        target = fetch_app(conn, user.id, app_id)
        if target is None:
            raise HTTPException(status_code=404, detail=f"Unknown app: {app_id}")
        target.revoked = True
        target.current_scopes = []
        save_app(conn, user.id, target)
        log_activity(conn, user.id, f"Revoked access for {target.name}")
        conn.commit()
        return reports_for(conn, user.id, [target])[0]


@app.post("/api/apps/{app_id}/reconnect")
def reconnect_app(app_id: str, user: CurrentUser) -> DriftReport:
    """Restore original seed scopes for a revoked app."""
    catalog = seed_catalog().get(user.id, [])
    seed = next((a for a in catalog if a.id == app_id), None)
    with db() as conn:
        target = fetch_app(conn, user.id, app_id)
        if target is None or seed is None:
            raise HTTPException(status_code=404, detail=f"Unknown app: {app_id}")
        target.revoked = False
        target.current_scopes = list(seed.baseline_scopes)
        target.baseline_scopes = list(seed.baseline_scopes)
        save_app(conn, user.id, target)
        conn.execute(
            "DELETE FROM alert_acks WHERE user_id = ? AND app_id = ?",
            (user.id, app_id),
        )
        log_activity(conn, user.id, f"Reconnected {target.name} with original scopes")
        conn.commit()
        return reports_for(conn, user.id, [target])[0]


@app.post("/api/apps/{app_id}/watch")
def toggle_watch(app_id: str, user: CurrentUser) -> DriftReport:
    with db() as conn:
        target = fetch_app(conn, user.id, app_id)
        if target is None:
            raise HTTPException(status_code=404, detail=f"Unknown app: {app_id}")
        target.watched = not target.watched
        save_app(conn, user.id, target)
        log_activity(
            conn,
            user.id,
            f"{'Watching' if target.watched else 'Unwatched'} {target.name}",
        )
        conn.commit()
        return reports_for(conn, user.id, [target])[0]


@app.get("/api/activity", response_model=list[ActivityItem])
def activity(user: CurrentUser) -> list[ActivityItem]:
    with db() as conn:
        rows = conn.execute(
            """
            SELECT id, message, created_at FROM activity
            WHERE user_id = ? ORDER BY id DESC LIMIT 20
            """,
            (user.id,),
        ).fetchall()
    return [ActivityItem(id=r["id"], message=r["message"], created_at=r["created_at"]) for r in rows]


@app.get("/api/report")
def export_report(user: CurrentUser) -> dict[str, object]:
    with db() as conn:
        apps = fetch_apps(conn, user.id)
        reports = [report.model_dump() for report in reports_for(conn, user.id, apps)]
        alerts = [a.model_dump() for a in alerts_for(conn, user.id, apps)]
        google_grants = [
            grant.model_dump() for grant in google_grant_reports(conn, user.id)
        ]
        google_requests = [
            request.model_dump()
            for request in google_scope_request_reports(conn, user.id)
        ]
    live = [r for r in reports if not r["revoked"]]
    return {
        "generated_at": utc_now(),
        "user": user.model_dump(),
        "summary": {
            "connected": len(live),
            "high_risk": sum(1 for r in live if r["overall_risk"] == "High"),
            "watched": sum(1 for r in reports if r["watched"]),
            "avg_risk_score": round(
                sum(r["risk_score"] for r in live) / max(len(live), 1), 1
            ),
        },
        "apps": reports,
        "alerts": alerts,
        "google_workspace_grants": google_grants,
        "google_workspace_requests": google_requests,
    }


@app.post("/api/reset")
def post_reset(user: CurrentUser) -> dict[str, str]:
    require_demo_user(user)
    catalog = seed_catalog().get(user.id, [])
    with db() as conn:
        conn.execute("DELETE FROM apps WHERE user_id = ?", (user.id,))
        conn.execute("DELETE FROM alert_acks WHERE user_id = ?", (user.id,))
        for app in catalog:
            upsert_app(conn, user.id, app)
        log_activity(conn, user.id, "Reset demo apps to original scopes")
        conn.commit()
    return {"status": "reset"}


app.mount("/", StaticFiles(directory=FRONTEND_DIR, html=True), name="frontend")
