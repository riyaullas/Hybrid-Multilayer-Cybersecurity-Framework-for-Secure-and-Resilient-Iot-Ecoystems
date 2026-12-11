# Deploying the Streamlit demonstration

This guide publishes MedSecure Sentinel as two hosted services:

```
Browser ──► Streamlit Community Cloud ──HTTPS + login token──► FastAPI backend (Railway or Render)
            streamlit_app/                                     Dockerfile.backend
            streamlit, requests, pandas only                   models, dataset, risk engine, auth
            no models, data, keys or database                  /data volume: SQLite DB + device private keys
```

- The **backend** is the existing FastAPI application, unchanged in behaviour. Its business logic is unchanged; the
  only additions are deployment settings (closed sign-up, admin bootstrap, a configurable key folder, and a production mode that refuses to start with the development JWT secret).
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
| `JWT_SECRET` | **Yes** | 48+ random characters (see below) | Signs login tokens. In production mode the backend refuses to start without it. |
| `BOOTSTRAP_ADMIN_USERNAME` | First start | e.g. `admin` | Name of the first administrator. |
| `BOOTSTRAP_ADMIN_PASSWORD` | First start | 12+ characters, chosen by you | Password of the first administrator. **Delete this variable after the first successful start.** |
| `JWT_MINUTES` | No | `60` (default) | How long a sign-in lasts. |
| `SIGNUP_MODE` | No | `admin` (production default) | `admin`: only an administrator can create accounts. `open`: public analyst sign-up (local development only). Unknown values behave as `admin`. |
| `DEPLOYMENT_MODE` | Preset | `production` (set in `Dockerfile.backend`) | Enables the production checks above. |
| `DATABASE_URL` | Preset | `sqlite:////data/medsecure.db` | Database on the persistent volume. |
| `DEVICE_KEY_DIR` | Preset | `/data/device_keys` | Device private keys on the persistent volume. |

Generate a JWT secret in PowerShell:

```powershell
[Convert]::ToBase64String((1..48 | ForEach-Object { Get-Random -Maximum 256 }) -as [byte[]])
```

### Streamlit Community Cloud (App settings → Secrets)

```toml
BACKEND_URL = "https://<your-backend-domain>"
```

That is the only frontend setting. See `streamlit_app/.streamlit/secrets.toml.example`.

---

## 2. Backend on Railway (recommended)

Railway provides persistent volumes and enough memory for PyTorch and the two Random Forest models. Expect about **1–1.5 GB RAM** in use. Billing is usage-based; check Railway's current pricing.

1. Sign in at railway.com with GitHub and choose **New Project → Deploy from GitHub repo → `medsecure-sentinel`**.
2. Railway reads `railway.toml` and builds `Dockerfile.backend` (first build ≈ 5–10 minutes; image ≈ 1–1.5 GB with CPU-only PyTorch).
3. In the service, open **Variables** and add `JWT_SECRET`, `BOOTSTRAP_ADMIN_USERNAME` and `BOOTSTRAP_ADMIN_PASSWORD`.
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
   `BACKEND_URL = "https://<your-backend-domain>"`.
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

- [ ] `/health` returns `ok`; the Streamlit sidebar shows **Backend online**.
- [ ] Sign-in works, and an anonymous `POST /api/v1/auth/register` returns **403**.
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
- **Single instance**: the backend uses SQLite and in-process caches, so run exactly one replica and one worker.
- **Data provenance**: dataset results come from `datasets/my_data.csv` (historical DMP IoMT flows), and simulations are labelled
  *Simulation*. Model outputs are predictions on historical records, not confirmed attacks.
- **Known warning**: the CICIoMT2024 network model was saved with scikit-learn 1.9.1 and is loaded with the pinned 1.8.0. The same warning
  appears in the local tests. Retraining or re-pinning is a separate decision.
- **Interactive API docs** (`/docs`) remain reachable on the backend URL; every data endpoint still requires a token.
