# lldap-access-sync

Removing someone from an LLDAP group stops new SSO logins, but existing accounts and sessions in the apps keep working.
This service closes that gap for an **LLDAP + Authelia** setup: it regularly compares groups with app accounts and
revokes or restores access. Access to an app requires the group `admins` or `app-<name>`.

| App (group suffix) | On revoke |
|---|---|
| `jellyfin`, `homeassistant`, `proxmox`, `vaultwarden` | account disabled |
| `ghostfolio` | role set to `INACTIVE` |
| `immich` | account soft-deleted (see below) |
| `grafana` | SSO account **deleted**, local account disabled |
| `portainer`, `jenkins` | account **deleted** |
| `trek`, `2fauth` | sessions and tokens revoked |

## Read before enabling

- It needs **admin credentials for every app**. Keep `.env` and `ssh/` private and run it on a trusted host.
- `DRY_RUN=true` is the default. Check the log, then set it to `false`.
- Put your own login in `PROTECT`.
- **Immich** permanently deletes soft-deleted users after its configured delay. Accounts are only revoked when that delay
  is at least 3650 days; the API key must be able to read the system config.
- **Portainer**: everyone with access is given the **administrator** role.
- Local accounts are matched by username or email, so a local account sharing a name with an LLDAP user is affected too.
- Ghostfolio, Trek and 2FAuth are changed directly in their databases, so an app update may break this.

## Usage

```bash
cp .env.example .env     # fill in only the apps you use
docker compose up -d --build
docker compose logs -f
```

The container must reach your apps, so attach it to their Docker network if needed.
Trek and 2FAuth need Python 3 on the SSH host and write access to their data.

Comments and logs are in Polish.
