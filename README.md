# Cross-App Permission Drift Auditor

Hackathon MVP that compares third-party OAuth app grants with a saved **baseline** and flags **permission drift** when grants expand. It includes a local simulation and an optional Google Workspace admin audit integration.

Each demo **user owns a different set of simulated apps**. Sign in, simulate scope expansion, revoke, and export a report. A Workspace administrator can separately connect Google token-audit logs to inspect OAuth app authorizations across their domain.

Newly registered users are marked as Workspace accounts and start with no mock apps; they use the Google Workspace audit integration as their data source. Only the built-in `alex`, `priya`, and `jordan` accounts receive demo apps and mock controls.

## Demo logins (easy cheat sheet)

Plaintext accounts are in **`data/demo_users.json`**. The same users are copied into SQLite at **`data/auditor.db`** on startup.

| Username | Password | Role | Apps |
|----------|----------|------|------|
| `alex` | `demo123` | Security analyst | CalSync Pro, FocusNotes, MailSort Lite |
| `priya` | `shipit` | Engineering lead | PR Lens, TeamPulse Bridge, DeployBot |
| `jordan` | `quota` | Revenue ops | CRM Connect, ZoomNotes, InvoiceGrab |

Jordan defaults to **light** theme; Alex and Priya default to **dark**. Anyone can toggle Light / Dark after login (saved on the user in SQLite).

## What it does

1. Login page with one-click demo accounts and dynamic account registration.
2. New accounts store a PBKDF2 password hash and start with no mock apps.
3. Built-in demo users have separate sample apps, baselines, and mock scope expansion.
4. Diffs grants against baseline, grades **Low / Medium / High**, risk score, and alerts.
5. Mock revoke/reconnect, watchlist, acknowledge alerts, search/filter, activity log, JSON export.
6. Workspace accounts hide mock simulation/reset controls and are prompted to connect a Workspace administrator.
7. Google Workspace integration syncs OAuth scope-request, authorization, denial, and revocation audit events, compares grants to a baseline, and includes them in the JSON export.

## Project layout

```
permission-drift-auditor/
  data/
    demo_users.json      # static bootstrap demo accounts; dynamic accounts stay in SQLite
    auditor.db           # created on first run (users, apps, sessions, activity)
  backend/
    main.py              # FastAPI, auth, diff engine, SQLite
    requirements.txt
    .env.example         # Google OAuth environment-variable template
  frontend/
    index.html           # login + Tailwind dashboard
  README.md
```

## Run locally

You need **Python 3.10+**.

```bash
cd backend
python -m venv .venv

# Windows (PowerShell)
.\.venv\Scripts\Activate.ps1

# macOS / Linux
# source .venv/bin/activate

pip install -r requirements.txt
uvicorn main:app --reload --port 8000
```

Open [http://127.0.0.1:8000](http://127.0.0.1:8000) and sign in.

After configuring the optional Google OAuth environment variables, start Uvicorn with `--env-file .env`.

### Optional Google Workspace setup

The Google integration uses the Google Workspace **Admin SDK Reports API** OAuth token-audit log. It does not use the ordinary Google sign-in flow and cannot inspect consumer Gmail accounts or domains for which the authorizing account lacks Workspace audit privileges. It syncs audit events on demand (not continuously or in real time); Google controls which events are available, and the initial sync is limited to the API's recent audit-history window.

1. In Google Cloud Console, create/select a project and enable the **Admin SDK API**.
2. Configure the OAuth consent screen and create an OAuth client of type **Web application**. Add this exact authorized redirect URI: `http://127.0.0.1:8000/api/google-workspace/callback`.
3. Copy `backend/.env.example` to `backend/.env`, then set `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET` from that OAuth client. Keep the redirect URI as shown, or change it to match the one registered in Google Cloud exactly.
4. Restart Uvicorn with `uvicorn main:app --reload --port 8000 --env-file .env`. Sign in to the local demo, choose **Connect Workspace admin**, and authorize with a Workspace administrator account that can read audit reports.
5. Choose **Sync audit logs** to import available scope-request, authorization, denial, and revocation events. The first authorization event observed for each user/app becomes its initial scope baseline. Use **Save Google baseline** to set a new baseline from current active grants.

The integration requests OpenID identity (`openid email`) and `https://www.googleapis.com/auth/admin.reports.audit.readonly`. If the consent screen is in testing mode, add the admin account as a test user. The Google OAuth connection and audit records are stored in the local SQLite database; the refresh token is stored there in plaintext for this MVP. A different Workspace admin cannot be connected to the same local demo user until the current connection and its audit data are cleared. Do not expose this demo or its database to untrusted users or use it for production administration without adding secure secret storage, access controls, and deployment hardening.

Google references: [OAuth token-audit events](https://developers.google.com/workspace/admin/reports/v1/appendix/activity/token) and [Reports API Activities.list](https://developers.google.com/workspace/admin/reports/reference/rest/v1/activities/list).

| Method | Path | Purpose |
|--------|------|---------|
| POST | `/api/login` | Create session cookie |
| POST | `/api/users` | Register a Workspace user (username, password, display name, role), create an empty apps list, and create a session |
| POST | `/api/logout` | Clear session |
| GET | `/api/me` | Current user |
| POST | `/api/me/theme` | Persist `light` or `dark` |
| GET | `/api/apps` | This user's apps + drift |
| GET | `/api/alerts` | Active alerts |
| GET | `/api/activity` | Recent actions |
| GET | `/api/report` | JSON export payload |
| POST | `/api/simulate-drift/all` | Expand scopes on this user's apps |
| POST | `/api/apps/{id}/revoke` | Mock revoke |
| POST | `/api/apps/{id}/reconnect` | Restore original scopes |
| POST | `/api/apps/{id}/watch` | Toggle watchlist |
| POST | `/api/alerts/{id}/ack` | Dismiss an alert |
| POST | `/api/reset` | Reset **this user** only |
| GET | `/api/google-workspace/status` | Google OAuth configuration and connection status |
| GET | `/api/google-workspace/connect` | Start Workspace admin OAuth authorization |
| GET | `/api/google-workspace/callback` | OAuth callback |
| GET | `/api/google-workspace/grants` | List imported Workspace OAuth grants and drift |
| GET | `/api/google-workspace/requests` | List recent Workspace scope requests and outcomes |
| POST | `/api/google-workspace/sync` | Sync Workspace OAuth token-audit events |
| POST | `/api/google-workspace/baseline` | Save current active Workspace grants as baseline |
| DELETE | `/api/google-workspace/connection` | Disconnect and clear stored Workspace audit data |
| GET | `/docs` | Swagger UI |

## Demo script

1. Open the login page. Click **Alex Chen** → Continue. Apps should be **Safe**.
2. **Simulate silent drift**. CalSync / MailSort pick up mailbox or Drive scopes.
3. Acknowledge an alert, watch an app, **Revoke Access**, then **Reconnect**.
4. Toggle **Light mode**. Export the JSON report.
5. Sign out and log in as **priya** — different apps (GitHub/chat), none of Alex's drift.

## Risk model (MVP)

| Severity | Example scopes |
|----------|----------------|
| Low | `calendar.readonly`, `openid`, `email`, `profile` |
| Medium | `drive.file`, `chat:write`, `mail.read` |
| High | `gmail.readonly`, `gmail.send`, `drive`, `repo`, `admin` |

Unknown scopes are treated as **Medium**.

## Notes

- The three bootstrap demo passwords are **plaintext on purpose** in `demo_users.json` so the team can find them during judging. New accounts are stored in SQLite with PBKDF2 password hashes and do not modify this bootstrap file. Existing demo credentials remain compatible. Do not ship the plaintext bootstrap pattern to production.
- Deleting `data/auditor.db` and restarting uvicorn re-seeds from the JSON file.
- The local demo accounts still use plaintext passwords. Google Workspace audit data is sensitive; this is a product/security demo, not a production IdP integration.
