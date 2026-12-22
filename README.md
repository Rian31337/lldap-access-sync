# lldap-access-sync

Take someone out of an LLDAP group and they lose access inside the apps too, not just at the login page.

Removing a user from a group stops new SSO logins, but existing accounts and sessions keep working.
This service closes that gap for an **LLDAP + Authelia** setup.

```mermaid
flowchart LR
    A[LLDAP groups] --> C[access-sync]
    B[Authelia user IDs] --> C
    C -- not in group --> D[Revoke access]
    C -- back in group --> E[Restore access]
```

## How it works

Every 2 minutes by default, it compares LLDAP groups with the accounts in each app.
Access requires the group `admins` or `app-<name>`, for example `app-immich`.

| App (group suffix) | On revoke | When added back |
|---|---|---|
| `jellyfin`, `homeassistant`, `proxmox`, `vaultwarden` | account disabled | enabled |
| `ghostfolio` | role set to `INACTIVE` | role set to `USER` |
| `immich` | account soft-deleted | restored |
| `grafana` (SSO account) | account **deleted** | created again at next login |
| `grafana` (local account) | account disabled | enabled |
| `portainer`, `jenkins` | account **deleted** | not restored by this service |
| `trek`, `2fauth` | sessions and tokens revoked | can log in again |

If LLDAP returns no users at all, the run is skipped so that nobody gets locked out by mistake.

## Read before enabling

> [!WARNING]
> This service holds **admin credentials for every app** and can delete accounts.
> Keep `.env` and `ssh/` private and run it on a trusted host.

- `DRY_RUN=true` is the default. Check the log, then set it to `false`.
- Put your own login in `PROTECT`.
- **Immich** permanently deletes soft-deleted users after its configured delay. Accounts are only revoked when that delay
  is at least 3650 days; the API key must be able to read the system config.
- **Portainer**: everyone with access is given the **administrator** role.
- Local accounts are matched by username or email, so one sharing a name with an LLDAP user is affected too.
- Ghostfolio, Trek and 2FAuth are changed directly in their databases, so an app update may break this.

## Quick start

```bash
git clone https://github.com/Rian31337/lldap-access-sync.git
cd lldap-access-sync
cp .env.example .env     # fill in only the apps you use
docker compose up -d --build
docker compose logs -f
```

An app is synced only when its URL is set. The container must reach your apps, so attach it to their Docker network if needed.
All settings are described in [`.env.example`](.env.example).

**Trek and 2FAuth** are reached over SSH: put a key in `ssh/id_ed25519` and set `APPS_SSH_TARGET`, `TREK_DB` and
`TWOFAUTH_DIR`. The host needs Python 3 and write access to their data.

## Status and limitations

Adapted from a private homelab setup. To make it public, addresses were moved to `.env`, and per-app switches and
the Immich safety check were added.

**Tested**, with simulated responses only: revoking in Immich (including the delay check) and Home Assistant,
and revoking Trek sessions on a sample database.

**Not tested in this public version:**
- the Docker build
- any run against real apps
- Grafana, Jellyfin, Portainer, Jenkins, Proxmox, Ghostfolio, Vaultwarden and 2FAuth
- restoring access, in any app

**Not done:**
- There are no automated tests or CI in the repo.
- There is no list of supported app versions.
- Immich and Ghostfolio administrators are never blocked automatically.
- There are no alerts; failures only appear in the log.
- Dependencies are not pinned.
- Comments and logs are in Polish only.

## License

No license has been chosen yet, so all rights are reserved for now.
