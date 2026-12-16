# Deploying the Streamlit demonstration

## Quick start: free, Streamlit Community Cloud only

The app can run entirely on free Streamlit Community Cloud. When no `BACKEND_URL` is configured, `streamlit_app/embedded_backend.py`
starts the unchanged FastAPI backend inside the Streamlit app, in production mode, on `127.0.0.1` only (the API is not public).

1. Sign in at share.streamlit.io with GitHub → **Create app → Deploy a public app from GitHub**.
2. Repository: this repository · Branch: `main` · Main file path: **`streamlit_app/streamlit_app.py`**.
3. **Advanced settings**: Python **3.13** (3.11–3.14 are supported). **Secrets**:
   ```toml
   BOOTSTRAP_ADMIN_USERNAME = "<your admin name>"
   BOOTSTRAP_ADMIN_PASSWORD = "<a strong password of 12+ characters>"
   ```
   Optionally add `JWT_SECRET` (otherwise a random one is generated each time the app starts). Do not set `BACKEND_URL`.
   For a **public read-only demonstration** (no sign-in for visitors), also add `PUBLIC_DEMO = true` (see below).
4. **Deploy**. The first build installs CPU-only PyTorch and takes several minutes. The first page load starts the backend and loads the
   models (up to a minute or two).
5. Sign in as the administrator, register the two dataset devices (Device Inventory → Register device) and create accounts as needed.

**Limitations of the free mode**
- Community Cloud storage is not persistent. When the app restarts, is redeployed or wakes from sleep (after a period without visitors),
  the database and device keys start empty again. The administrator is recreated from the secrets; devices, extra accounts, incidents and
  audit entries must be recreated. Re-register the two devices before a demonstration.
- PyTorch and the models need roughly 1–1.5 GB of memory, within Community Cloud's limits but close to them. If the app is stopped for
  exceeding resources, use the two-service setup below.
- `BOOTSTRAP_ADMIN_PASSWORD` must stay in the secrets so the administrator can be recreated. Streamlit secrets are private to the app owner.

### Public read-only demonstration (`PUBLIC_DEMO = true`)

Visitors open the Overview directly, without signing in, and can browse every section from the sidebar (the same sections, in the same
order, as the React dashboard: all 20 of its sections). The top bar shows **READ-ONLY DEMO** and **Public visitor**. Nothing they
do can change saved data:
- Each browser session gets a token for the backend's **viewer** role. The restriction is enforced by the backend, not by the pages.
- **Demonstrations run as previews.** Visitors can run the analyses and simulations: the authentication demonstration (valid,
  tampered and replayed signatures), communication analysis, held-out traffic predictions, manual-flow classification with the Random
  Forest and the RFE + MLP, CNN image classification, Isolation Forest inference, risk recalculation and the eight Guided Demo Lab
  scenarios. For these requests the backend runs its real code and models in a database transaction that is always rolled back,
  marks the response `X-MedSecure-Preview: not-saved`, and the page labels the result **Preview: not saved**. No event, incident,
  audit entry, challenge or risk change is kept.
- Every other change is refused with 403 (device registration, the separate challenge / sign / verify steps, incident updates,
  settings, seeding and account management). Those buttons are replaced by a 🔒 notice.
- Results come from what the application has recorded. At every start-up the backend registers the two legitimate dataset devices
  (`84:3a:4b:0f:5b:94`, `b8:ca:3a:cf:0b:87`) and runs only the **dataset-derived** analyses (communication indicators and held-out
  traffic predictions, which also set the risk score), recorded with actor `system`. No simulation runs automatically. Existing
  devices and results are left as they are.
- The public audit view shows action, resource, outcome and time only: no account names, sign-in records or request details
  (such as IP addresses).
- **Administrator sign-in** in the sidebar opens the normal sign-in page; an administrator's actions are saved as before, and those
  results are then visible to visitors (until the next restart on free hosting). Signing out returns to the public view.
- **Guided Demo Lab** starts with a demonstration walkthrough: a suggested order for presenting the whole project, with a link to
  each page.
- Without `PUBLIC_DEMO`, the app requires sign-in as before; the viewer token endpoint does not exist and viewer tokens are refused.

### Administrator cannot sign in after changing the secrets

`BOOTSTRAP_ADMIN_USERNAME` / `BOOTSTRAP_ADMIN_PASSWORD` only **create** the first administrator. Once an administrator exists,
changing them has no effect, and the app log says `BOOTSTRAP_ADMIN_* ignored: an administrator already exists (<name>)`.
To set that administrator's password from the secrets, without touching any other data:

1. In the secrets, set `BOOTSTRAP_ADMIN_USERNAME` to the existing administrator's name (shown in that log line), set
   `BOOTSTRAP_ADMIN_PASSWORD` to the new password (12+ characters), and add `ADMIN_PASSWORD_RESET = true`.
2. Reboot the app. The log shows `Administrator password reset from deployment secrets: <name>`. The reset also clears that
   account's failed-login count and lock, and is recorded in the audit trail as `user.admin_password_reset`.
3. Sign in, then **remove `ADMIN_PASSWORD_RESET`** from the secrets.

The reset never creates a second administrator or promotes another user. If the secrets are refused (a username that is not an
existing administrator, or a password under 12 characters), no account is changed and the app still starts; the log says
`Administrator secrets not applied, no account was changed: …` and lists the existing administrators. If the sign-in page says *Too many failed sign-in attempts from this connection*, wait 15 minutes or
reboot (that block is kept in memory only). The same switch works on Railway or Render as a service variable.

The rest of this guide describes the two-service setup with a persistent backend (Railway or Render), which keeps data across restarts.

This guide publishes MedSecure Sentinel as two hosted services:

```
Browser ──► Streamlit Community Cloud ──HTTPS + login token──► FastAPI backend (Railway or Render)
            streamlit_app/                                     Dockerfile.backend
            streamlit, requests, pandas only                   models, dataset, risk engine, auth
            no models, data, keys or database                  /data volume: SQLite DB + device private keys
```

- The **backend** is the existing FastAPI application. Its security and ML logic is unchanged; the additions are deployment and
  hardening settings: closed sign-up, administrator bootstrap, a configurable key folder, per-connection login rate limiting
  with an account-level lockout backstop, and a production mode that refuses to start without a strong JWT secret.
- The **Streamlit frontend** (`streamlit_app/`) is a separate presentation layer. It calls the backend's REST API for
  every value it shows and labels each result by its source: *dataset*, *application*, *simulation* or *risk engine*.
- The **React frontend** is untouched and still works against a local backend as described in the README.

Nothing secret goes to GitHub. The database (`medsecure.db`) and private device keys (`device_keys/`) stay out of Git and out of the
container image. The hosted backend starts with an empty database on its own persistent volume.

---

## 1. Settings reference

### Backend (Railway or Render → service variables)

| Variable | Required | Value | Purpose |
|---|---|---|---|
| `JWT_SECRET` | **Yes** | 48 random bytes from a secure generator (see below) | Signs login tokens. In production mode the backend refuses to start if it is missing, a repository default, shorter than 32 characters, low in variety, a repeated pattern, sequential, or contains a placeholder word. |
| `BOOTSTRAP_ADMIN_USERNAME` | First start | e.g. `admin` | Name of the first administrator. |
| `BOOTSTRAP_ADMIN_PASSWORD` | First start | 12+ characters, chosen by you | Password of the first administrator. **Delete this variable after the first successful start.** |
| `JWT_MINUTES` | No | `60` (default) | How long a sign-in lasts. |
| `FRONTEND_PROXY_KEY` | **Yes, for Streamlit** | 48 random bytes, different from `JWT_SECRET` | Shared with the Streamlit app, so login limits apply to each end user rather than to the Streamlit server as a whole (see §7). Checked like `JWT_SECRET` when set. |
| `LOGIN_RATE_MAX_FAILURES_PER_ACCOUNT` | No | `5` (default) | Failed sign-ins from one connection for one username before that connection is blocked for that username. |
| `LOGIN_RATE_MAX_FAILURES_PER_SOURCE` | No | `20` (default) | Failed sign-ins from one connection across all usernames before the connection is blocked. |
| `LOGIN_RATE_WINDOW_MINUTES` / `LOGIN_RATE_BLOCK_MINUTES` | No | `15` / `15` (default) | Counting window and block length for the two limits above. |
| `LOGIN_MAX_FAILURES` | No | `20` (default) | Account-wide backstop: consecutive failed sign-ins from any mix of connections before the account is locked. |
| `LOGIN_LOCKOUT_MINUTES` | No | `15` (default) | How long the account lock lasts; it expires on its own. |
| `ADMIN_PASSWORD_RESET` | No | `true` only while recovering access | Sets the existing administrator `BOOTSTRAP_ADMIN_USERNAME`'s password to `BOOTSTRAP_ADMIN_PASSWORD` and clears its lock at start-up. Remove after signing in. |
| `PUBLIC_DEMO` | No | `true` for a public read-only demonstration | Visitors browse without signing in using the read-only viewer role; the dataset devices and dataset analyses are prepared at start-up. |
| `SIGNUP_MODE` | No | `admin` (production default) | `admin`: only an administrator can create accounts. `open`: public analyst sign-up (local development only). Unknown values behave as `admin`. |
| `DEPLOYMENT_MODE` | Preset | `production` (set in `Dockerfile.backend`) | Enables the production checks above. |
| `DATABASE_URL` | Preset | `sqlite:////data/medsecure.db` | Database on the persistent volume. |
| `DEVICE_KEY_DIR` | Preset | `/data/device_keys` | Device private keys on the persistent volume. |

Generate a JWT secret with a cryptographically secure generator (either command works):

```powershell
$b = New-Object byte[] 48; [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b); [Convert]::ToBase64String($b)
```

```powershell
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

The startup checks reject obviously weak values, but passing them does not prove a value is random. Always use one of the
generators above, never a value you typed or invented. Do not reuse the secret anywhere else, and do not paste it into chat or e-mail.

### Streamlit Community Cloud (App settings → Secrets)

```toml
BACKEND_URL = "https://<your-backend-domain>"
FRONTEND_PROXY_KEY = "<the same value as the backend's FRONTEND_PROXY_KEY>"
```

Generate `FRONTEND_PROXY_KEY` with the same command as `JWT_SECRET`, but as a separate value. These are the only frontend settings. See `streamlit_app/.streamlit/secrets.toml.example`.

---

## 2. Backend on Railway (recommended)

Railway provides persistent volumes and enough memory for PyTorch and the two Random Forest models. Expect about **1–1.5 GB RAM** in use. Billing is usage-based; check Railway's current pricing.

1. Sign in at railway.com with GitHub and choose **New Project → Deploy from GitHub repo → `medsecure-sentinel`**.
2. Railway reads `railway.toml` and builds `Dockerfile.backend` (first build ≈ 5–10 minutes; image ≈ 1–1.5 GB with CPU-only PyTorch).
3. In the service, open **Variables** and add `JWT_SECRET`, `FRONTEND_PROXY_KEY`, `BOOTSTRAP_ADMIN_USERNAME` and `BOOTSTRAP_ADMIN_PASSWORD`.
4. Open **Settings → Volumes → Add volume**, mount path **`/data`**. This stores the database and device keys across restarts and redeploys.
5. Open **Settings → Networking → Generate domain**. Note the `https://…up.railway.app` address.
6. Redeploy, then check `https://<domain>/health`. It should return `{"status":"ok",…}`. The deploy log shows
   `Bootstrap administrator created: <name>`.
7. **Remove `BOOTSTRAP_ADMIN_PASSWORD`** from Variables, then redeploy. The administrator stays in the database. The bootstrap only ever runs when no administrator exists.

> The container runs as root so that it can write to the mounted volume (Railway volumes are root-owned).

### Alternative: Render

1. **New → Web Service → Build from a Git repository**, Runtime **Docker**, Dockerfile path `./Dockerfile.backend`.
2. Instance type with **at least 2 GB RAM** (Standard). The 512 MB tiers cannot load PyTorch and the models together.
3. **Disks → Add disk**, mount path **`/data`**, 1 GB. Persistent disks require a paid instance.
4. Add the same variables as for Railway. Health check path: `/health`.
5. After the first successful start, remove `BOOTSTRAP_ADMIN_PASSWORD`.

Do not use a free tier whose storage resets on restart for the final demonstration: registered devices, keys and incidents would be lost.

---

## 3. Frontend on Streamlit Community Cloud

1. Sign in at share.streamlit.io with GitHub and click **Create app → Deploy a public app from GitHub**.
2. Repository `medsecure-sentinel`, branch `main`, main file path **`streamlit_app/streamlit_app.py`**.
3. **Advanced settings**: choose the newest Python version offered (tested locally with 3.14). Under **Secrets**, paste
   `BACKEND_URL = "https://<your-backend-domain>"` and `FRONTEND_PROXY_KEY = "<same value as the backend>"`.
4. Deploy. Streamlit installs `streamlit_app/requirements.txt` (streamlit, requests, pandas only).
5. Optional: under **Settings → Sharing**, restrict who can view the app. The app also requires a MedSecure Sentinel sign-in.

---

## 4. First sign-in and accounts

1. Open the Streamlit URL and sign in with the bootstrap administrator.
2. Open **User Accounts** (administrators only) and create accounts for teammates and examiners. Use the **analyst** role unless
   someone must register devices.
3. Open **Device Inventory → Register device** and register the two dataset devices: the sensor `84:3a:4b:0f:5b:94` and the server
   `b8:ca:3a:cf:0b:87`. The third dataset MAC (`d8:9e:f3:95:02:75`) is not offered: it never uses an IP address of its own.

The interactive admin script also works from a shell in the container (`railway ssh` or the Render shell):
`python scripts/create_admin.py`. It prompts for the password and never reads it from arguments.

---

## 5. Pre-demonstration checklist

- [ ] `/health` returns `ok`; the Streamlit top bar shows **API connected** (on the sign-in page: **Backend: Online**).
- [ ] Sign-in works, and an anonymous `POST /api/v1/auth/register` returns **403**.
- [ ] Five wrong passwords for a test account from one browser block that browser for that account (HTTP 429, 15 minutes). The same
      account still signs in from another network (for example a phone on mobile data), and other accounts are unaffected.
- [ ] Device Inventory lists both dataset devices.
- [ ] Device Authentication: verify → *Verified*; verify again → replay rejected; edited signature → *Rejected*.
- [ ] Communication Security on the sensor → severity **High** (identity conflict with `d8:9e:f3:95:02:75`).
- [ ] Network Traffic AI on the server → 3,264 held-out flows, 409 labelled attack.
- [ ] Overview shows events labelled by source.
- [ ] `BOOTSTRAP_ADMIN_PASSWORD` has been removed from the backend variables.

The first request after the backend starts loads the models and can take 10–30 seconds.

---

## 6. Running the Streamlit frontend locally

```powershell
python -m venv streamlit_app\.venv
streamlit_app\.venv\Scripts\python.exe -m pip install -r streamlit_app\requirements-dev.txt
```

Start the backend as in the README, then:

```powershell
$env:BACKEND_URL = "http://127.0.0.1:8000"; streamlit_app\.venv\Scripts\streamlit.exe run streamlit_app\streamlit_app.py
```

With a local backend in its default development mode, sign-up is open and the React app's accounts work unchanged.

### Tests

```powershell
streamlit_app\.venv\Scripts\python.exe -m pytest streamlit_app\tests -q -p no:logging
```

The tests start the real backend from `backend\.venv` in production mode, on a temporary database and key folder.
Your `backend\medsecure.db` and `backend\device_keys` are never touched. They then drive every Streamlit page with
Streamlit's `AppTest`. Set `MEDSECURE_BACKEND_DIR` to run them against another copy of the backend, such as a staged container layout.

---

## 7. Security notes and limitations

- **Secrets** live only in the hosting dashboards. `.gitignore` excludes `*.db`, `*.pem`, `.env*` and `.streamlit/secrets.toml`;
  `.dockerignore` keeps the same files, `frontend/`, `ml_image_detection/` and the test suite out of the image.
- **Device private keys** are created by the backend at registration and stay on its volume. The *Sign challenge (simulated device)*
  step uses them server-side to stand in for a physical device. This is a development simulation and is labelled as such in the app.
- **Transport**: Railway, Render and Streamlit Community Cloud serve HTTPS. Login tokens are held only in the Streamlit session's
  memory and are never shown on screen.
- **Login protection** works in two layers, so that guessing is stopped without letting one attacker lock a user out:
  1. *Per connection* (in memory): 5 failed sign-ins from one connection for one username block that connection for that username,
     and 20 failures from one connection across any usernames block the connection. Each block lasts 15 minutes and returns HTTP 429.
     The account itself stays usable from every other connection. A correct password from a connection clears that connection's
     count for the account. Logged as `auth.rate_limit`.
  2. *Per account* (backstop, in the existing `failed_logins` and `locked_until` columns): 20 consecutive failures from any mix of connections
     lock the account for 15 minutes. While locked, even the correct password is refused, and further attempts neither count nor extend
     the lock. Logged as `auth.lockout`.

  Unknown usernames are counted like real ones and still pay the password-hashing cost. Every 401 uses the same message,
  so responses do not reveal which usernames exist.
- **Which connection?** All Streamlit users reach the backend from the Streamlit server. The Streamlit app therefore forwards each user's
  address in `X-MedSecure-Client-IP`, together with `FRONTEND_PROXY_KEY`. The backend uses the forwarded address only when the key matches.
  Direct API callers are keyed by their connection address and cannot choose a forwarded one. **Without `FRONTEND_PROXY_KEY`, all Streamlit
  users share one connection**, so 20 failures by anyone would block every Streamlit sign-in for 15 minutes. Set it in both places.
- **Limits of this protection**:
  - Streamlit documents its user address as best-effort and spoofable through proxies. Someone could therefore avoid the
    per-connection limits by faking addresses, but they still hit the account-level backstop (20 guesses per 15 minutes per account).
  - Someone with many connections (at least 4 at the defaults) can still lock an account by deliberately failing 20 times.
  - Users behind one shared address (a campus network) share the 20-failure connection limit.
  - The per-connection counters reset when the backend restarts.
- **Infrastructure details**: the Streamlit app shows only *Backend: Online / Offline*; the backend address and connection errors
  are never displayed.
- **Single instance**: the backend uses SQLite and in-process caches, so run exactly one replica and one worker.
- **Data provenance**: dataset results come from `datasets/my_data.csv` (historical DMP IoMT flows), and simulations are labelled
  *Simulation*. Model outputs are predictions on historical records, not confirmed attacks.
- **Known warning**: the CICIoMT2024 network model was saved with scikit-learn 1.9.1 and is loaded with the pinned 1.8.0. The same warning
  appears in the local tests. Retraining or re-pinning is a separate decision.
- **Interactive API docs** (`/docs`) remain reachable on the backend URL; every data endpoint still requires a token. The backend
  address is not secret: anyone who learns it can reach the login endpoint, which is protected by the limits above.
- **Proxy headers**: the container starts uvicorn with `--proxy-headers --forwarded-allow-ips='*'`, so the connection address comes from
  the platform's `X-Forwarded-For`. How Railway or Render populate that header has not been verified here. If a platform passes through
  client-supplied values, direct API callers could vary their apparent address. The account-level backstop still applies.
  Uvicorn's `FORWARDED_ALLOW_IPS` variable can narrow which proxies are trusted.
