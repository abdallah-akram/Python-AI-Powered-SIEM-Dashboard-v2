# Keeping the dashboard always on

Goal: the dashboard keeps running by itself, comes back after a restart
or a failure, and does not need someone to start a Python file by hand.

Fixed rules for every method:

- Dashboard port `5000` is **never published to the internet**. Only
  `80/443` are published, through an HTTPS proxy (Caddy), when a domain
  is ready.
- `LAB_MODE=0` for any real run. Lab mode is for the university demo only.
- Secrets live in a `.env` file on the machine itself, not in Git and not
  in chat. Create `.env` yourself on the machine (there is no example
  file in the repo) and set `SIEM_SECRET_KEY` to a random value,
  `SIEM_DOMAIN` when the domain is ready, and `SIEM_COOKIE_SECURE=1`
  only with HTTPS:

  ```bash
  python -c "import secrets; print(secrets.token_hex(32))"
  ```

- Create the first Admin account yourself from `/setup` when the
  dashboard first opens with no users. There is no default account or
  password, and the page disables itself permanently after the first
  account. Complete it immediately over HTTPS or an SSH tunnel.
  CLI alternative:
  `docker compose exec dashboard python -m siem_dashboard.cli create-user --username <name> --role Admin`
  with the password in `SIEM_NEW_USER_PASSWORD` in that command's
  environment only. Change your own username/password later in Account
  settings; Admins manage users under Users and Roles.

## Server preparation and ownership (before first start)

- **Prepare the server:** apply OS updates, log in over SSH with a
  key only (disable SSH password authentication), create a non-root
  admin user, and install Docker with the Compose plugin (Method A)
  or Python 3 + systemd (Method C). Open only `22` (SSH, ideally
  restricted to your addresses) plus `80/443` when the domain is
  ready; port `5000` stays closed from outside.
- **Name the owners:** one named person owns DNS (domain, records,
  renewal) and one named person owns backups (scheduled backup,
  off-box copy, monthly restore drill). "The team" is not an owner;
  if nobody owns backups, there are no backups.
- **First Admin:** `/setup` is one-time (only while zero users
  exist), CSRF-protected and rate-limited, and returns 404 forever
  after the first account — complete it immediately over HTTPS or
  an SSH tunnel. The password must be at least 12 characters using
  at least three of lowercase/uppercase/numbers/symbols. If the
  account is created for someone else, hand the initial password
  over through a secure channel (never plaintext chat/email) and
  have them change it at first login.
- **Connector checks:** before pointing a real connector at the
  dashboard, confirm its `dead_letter` count is 0, its spool
  directory is writable only by the connector's own user (queued
  events live there), and events never carry tokens, cookies,
  passwords or other secrets — documented fields only.
- **Owner-approval go-live gate:** production monitoring starts
  only after the owner explicitly approves the deployment (host,
  domain/HTTPS, persistent volume attached and verified by login
  across a redeploy, `SIEM_SECRET_KEY` + `SIEM_ENCRYPTION_KEY` set,
  backup taken and restore drill passed). Until that approval,
  staging/synthetic data only.

## Method A — recommended: small server + Docker

Works on a small VPS or cloud server. The dashboard runs under gunicorn
(a real production server, not the Flask development server) and comes
back by itself after any restart.

```bash
# On the server, once:
git clone <repo-url> siem-dashboard
cd siem-dashboard
# Create .env yourself: random SIEM_SECRET_KEY (and SIEM_DOMAIN when ready)
docker compose up -d --build
docker compose ps           # status
curl http://127.0.0.1:5000/health
docker compose logs -f dashboard
```

- The database, backups and model live in the `siem-data` volume mounted
  at `/data`, so they survive image updates. Details: `docs/OPERATIONS.md`.
- Update: `git pull && docker compose up -d --build`
- Stop: `docker compose down` (data stays in the volume).
  **Do not use `docker compose down -v`** — that deletes the volume and
  the data with it.
- Backup (written to `/data/backups/` with a dated name):

  ```bash
  docker compose exec dashboard python -m siem_dashboard.cli backup
  ```

### HTTPS with a domain (optional, when the domain is ready)

1. Point the domain's DNS at the server address.
2. Set `SIEM_DOMAIN=<domain>` and `SIEM_COOKIE_SECURE=1` in `.env`.
3. Run: `docker compose --profile https up -d`
4. Open only `80/443` in the firewall (and `22` for SSH-key admin).
   Port `5000` stays closed from outside.

Caddy obtains the HTTPS certificate by itself. Before the domain and DNS
are ready, do not enable that profile; reach the dashboard from the
server itself or through an SSH tunnel:

```bash
ssh -L 5000:127.0.0.1:5000 user@server
# then open http://127.0.0.1:5000 on your machine
```

## Method B — local Windows machine

The dashboard starts at sign-in and restarts if it falls over, through
Task Scheduler. The server here is waitress because gunicorn does not run
on Windows.

```powershell
cd <project-folder>
python -m venv .venv
.venv\Scripts\pip install -r requirements.txt
# Create .env yourself: random SIEM_SECRET_KEY and LAB_MODE=0
powershell -ExecutionPolicy Bypass -File deploy\windows\install-task.ps1
```

- Verify: open `http://127.0.0.1:5000/health`
- Stop/remove: `powershell -ExecutionPolicy Bypass -File deploy\windows\uninstall-task.ps1`
- Alternative: NSSM can run the same command as a real Windows service if
  it must run before sign-in: `.venv\Scripts\python.exe scripts\run_dashboard.py`
  with the project folder as working directory. Download NSSM only from
  its official site.

Note: while the machine is off or asleep, the dashboard is down. For real
always-on monitoring, Method A is the right one.

## Method C — Linux without Docker (systemd)

```bash
sudo useradd --system --home /opt/siem-dashboard siem
sudo mkdir -p /opt/siem-dashboard /var/lib/siem-dashboard/models
# Copy the project to /opt/siem-dashboard and create .venv and .env there
sudo cp deploy/siem-dashboard.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now siem-dashboard
systemctl status siem-dashboard
curl http://127.0.0.1:5000/health
journalctl -u siem-dashboard -f
```

The service restarts by itself (`Restart=always`), runs with restricted
privileges, and keeps data in `/var/lib/siem-dashboard`.

## Daily checks

| Question | Command |
|---|---|
| Is it up? | `curl http://127.0.0.1:5000/health` returns `{"status":"ok"}` |
| Logs? | `docker compose logs -f` or `journalctl -u siem-dashboard -f` |
| Update? | `git pull && docker compose up -d --build` |
| Backup? | The `backup` command above, and copy the file off the server regularly |

## Operating decisions still open

Where to host (VPS or cloud), the domain, and who administers the
server. This package is ready to run, but nothing is published or paid
for until that decision is confirmed.
