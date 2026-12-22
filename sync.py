"""access-sync: grupy LLDAP -> konta w aplikacjach.

Zasada: dostep do aplikacji <app> ma uzytkownik z grupy ADMIN_GROUP ('admins') albo GROUP_PREFIX<app> ('app-<app>').
Konto w aplikacji, ktore nalezy do tozsamosci z Authelii/LLDAP, a ta tozsamosc nie ma dostepu
(albo zostala usunieta z LLDAP), jest blokowane / jego sesje uniewazniane. Dane nie sa kasowane.
Ponowne dodanie do grupy przywraca dostep. Konta lokalne (bez odpowiednika w LLDAP/Authelii)
nie sa dotykane. Konta z PROTECT nigdy nie sa blokowane.
"""
import json
import os
import shlex
import shutil
import sqlite3
import ssl
import subprocess
import tempfile
import time
import traceback

import psycopg
import requests
import urllib3
import websocket

ENV = os.environ
TLS_VERIFY = ENV.get("TLS_VERIFY", "true").lower() != "false"
if not TLS_VERIFY:
    urllib3.disable_warnings()
ADMIN_GROUP = ENV.get("ADMIN_GROUP", "admins")
GROUP_PREFIX = ENV.get("GROUP_PREFIX", "app-")
# Immich trwale kasuje konto po deleteDelay dniach - przy krotszym nie blokujemy nikogo
IMMICH_MIN_DELETE_DELAY = 3650
INTERVAL = int(ENV.get("INTERVAL", "120"))
DRY = ENV.get("DRY_RUN", "true").lower() != "false"
PROTECT = {x.strip().lower() for x in ENV.get("PROTECT", "").split(",") if x.strip()}
STATE_FILE = "/state/state.json"


def log(msg):
    print(time.strftime("%Y-%m-%d %H:%M:%S"), ("[DRY] " if DRY else "") + msg, flush=True)


def load_state():
    try:
        return json.load(open(STATE_FILE))
    except (OSError, ValueError):
        return {}


def save_state(state):
    tmp = STATE_FILE + ".tmp"
    json.dump(state, open(tmp, "w"), indent=1, sort_keys=True)
    os.replace(tmp, STATE_FILE)


def url(name):
    return ENV[name].rstrip("/")


# ---------------------------------------------------------------- tozsamosci

def lldap_users():
    base = url("LLDAP_URL")
    tok = requests.post(f"{base}/auth/simple/login", timeout=15,
                        json={"username": ENV["LLDAP_USER"], "password": ENV["LLDAP_PASSWORD"]}).json()["token"]
    r = requests.post(f"{base}/api/graphql", timeout=15, headers={"Authorization": f"Bearer {tok}"},
                      json={"query": "{users{id email displayName groups{displayName}}}"})
    r.raise_for_status()
    users = r.json()["data"]["users"]
    return {u["id"].lower(): {"email": (u["email"] or "").lower(), "name": u["displayName"] or "",
                              "groups": {g["displayName"] for g in u["groups"]}} for u in users}


def authelia_subs():
    """Mapa sub (opaque identifier z Authelii) -> nazwa uzytkownika. Czytane z kopii bazy (WAL)."""
    tmp = tempfile.mkdtemp()
    try:
        for suffix in ("", "-wal", "-shm"):
            src = "/authelia/db.sqlite3" + suffix
            if os.path.exists(src):
                shutil.copy(src, os.path.join(tmp, "db.sqlite3" + suffix))
        con = sqlite3.connect(os.path.join(tmp, "db.sqlite3"))
        rows = con.execute("select identifier, username from user_opaque_identifier").fetchall()
        con.close()
        return {str(i): u.lower() for i, u in rows}
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


class Ctx:
    def __init__(self, users, subs, state):
        self.users = users
        self.subs = subs
        self.state = state
        self.known = set(users) | set(subs.values())
        self.actions = 0

    def allowed(self, app, uid):
        u = self.users.get(uid)
        return bool(u) and (ADMIN_GROUP in u["groups"] or GROUP_PREFIX + app in u["groups"])

    def by_email(self, email):
        email = (email or "").lower()
        for uid, u in self.users.items():
            if email and u["email"] == email:
                return uid
        return None

    def by_name(self, name):
        n = (name or "").strip().lower()
        if n in self.known:
            return n
        for uid, u in self.users.items():
            if n and u["name"].strip().lower() == n:
                return uid
        return None

    def decide(self, app, uid, active):
        """Zwraca 'revoke', 'restore' albo None."""
        if uid is None or uid not in self.known:
            return None
        want = self.allowed(app, uid)
        if not want and uid in PROTECT:
            log(f"{app}: {uid} nie ma dostepu, ale jest na liscie PROTECT - pomijam")
            return None
        if active and not want:
            return "revoke"
        if not active and want:
            return "restore"
        return None

    def act(self, app, uid, what, fn):
        log(f"{app}: {what} -> {uid}")
        self.actions += 1
        if not DRY:
            fn()


# ---------------------------------------------------------------- aplikacje

def sync_grafana(c):
    s = requests.Session()
    admin = ENV.get("GRAFANA_ADMIN_USER", "admin")
    s.auth = (admin, ENV["GRAFANA_ADMIN_PASSWORD"])
    s.verify = TLS_VERIFY
    base = url("GRAFANA_URL")
    users = s.get(f"{base}/api/users/search?perpage=1000", timeout=15).json()["users"]
    for u in users:
        uid = u["login"].lower()
        if uid == admin.lower():
            continue
        if u.get("isExternal") or u.get("authLabels"):
            # Grafana nie pozwala blokowac kont z SSO: wylogowanie + usuniecie (konto powstanie ponownie
            # przy nastepnym logowaniu po nadaniu dostepu; Grafana trzyma tu tylko preferencje)
            if uid in c.known and not c.allowed("grafana", uid) and uid not in PROTECT:
                def run(u=u):
                    s.post(f"{base}/api/admin/users/{u['id']}/logout", timeout=15)
                    s.delete(f"{base}/api/admin/users/{u['id']}", timeout=15).raise_for_status()
                c.act("grafana", uid, "revoke (wylogowanie + usuniecie konta SSO)", run)
            continue
        d = c.decide("grafana", uid, not u["isDisabled"])
        if d:
            c.act("grafana", uid, d, lambda u=u, d=d: s.post(
                f"{base}/api/admin/users/{u['id']}/{'disable' if d == 'revoke' else 'enable'}", timeout=15).raise_for_status())


def sync_jellyfin(c):
    base = url("JELLYFIN_URL")
    h = {"Authorization": f'MediaBrowser Token="{ENV["JELLYFIN_API_KEY"]}"'}
    for u in requests.get(f"{base}/Users", headers=h, verify=TLS_VERIFY, timeout=15).json():
        uid = u["Name"].lower()
        d = c.decide("jellyfin", uid, not u["Policy"]["IsDisabled"])
        if d:
            def run(u=u, d=d):
                p = dict(u["Policy"])
                p["IsDisabled"] = d == "revoke"
                requests.post(f"{base}/Users/{u['Id']}/Policy", headers=h, json=p, verify=TLS_VERIFY, timeout=15).raise_for_status()
            c.act("jellyfin", uid, d, run)


def sync_homeassistant(c):
    ws = websocket.create_connection(
        url("HA_URL").replace("http", "ws", 1) + "/api/websocket", timeout=20,
        sslopt={} if TLS_VERIFY else {"cert_reqs": ssl.CERT_NONE, "check_hostname": False})
    try:
        ws.recv()
        ws.send(json.dumps({"type": "auth", "access_token": ENV["HA_TOKEN"]}))
        if json.loads(ws.recv()).get("type") != "auth_ok":
            raise RuntimeError("HA auth failed")
        ws.send(json.dumps({"id": 1, "type": "config/auth/list"}))
        users = json.loads(ws.recv())["result"]
        mapping = c.state.setdefault("ha_users", {})
        n = 2
        for u in users:
            if u.get("system_generated") or u.get("is_owner"):
                continue
            if not any(cr.get("type") == "auth_oidc" for cr in u.get("credentials", [])):
                continue
            uid = mapping.get(u["id"]) or c.by_name(u.get("username")) or c.by_name(u.get("name"))
            if uid:
                mapping[u["id"]] = uid
            d = c.decide("homeassistant", uid, u.get("is_active", True))
            if d:
                def run(u=u, d=d, n=n):
                    ws.send(json.dumps({"id": n, "type": "config/auth/update", "user_id": u["id"],
                                        "is_active": d == "restore"}))
                    r = json.loads(ws.recv())
                    if not r.get("success"):
                        raise RuntimeError(r)
                c.act("homeassistant", uid, d, run)
                n += 1
    finally:
        ws.close()


def sync_immich(c):
    base = url("IMMICH_URL") + "/api"
    h = {"x-api-key": ENV["IMMICH_API_KEY"]}
    delay = None
    for u in requests.get(f"{base}/admin/users?withDeleted=true", headers=h, verify=TLS_VERIFY, timeout=15).json():
        uid = c.subs.get(u.get("oauthId") or "") or c.by_email(u.get("email"))
        active = u.get("deletedAt") is None
        if not active and u.get("status") not in ("deleted",):
            continue  # w trakcie trwalego usuwania - nie ruszamy
        d = c.decide("immich", uid, active)
        if d == "revoke" and u.get("isAdmin"):
            log(f"immich: {uid} to administrator Immicha - nie blokuje automatycznie")
            continue
        if d == "revoke":
            if delay is None:
                r = requests.get(f"{base}/system-config", headers=h, verify=TLS_VERIFY, timeout=15)
                r.raise_for_status()
                delay = r.json()["user"]["deleteDelay"]
            if delay < IMMICH_MIN_DELETE_DELAY:
                log(f"immich: deleteDelay={delay} dni, wymagane min. {IMMICH_MIN_DELETE_DELAY} - nie blokuje {uid}")
                continue
        if d:
            # przy dlugim deleteDelay "usuniecie" = blokada konta bez kasowania zdjec
            c.act("immich", uid, d, lambda u=u, d=d: (
                requests.delete(f"{base}/admin/users/{u['id']}", headers=h, json={"force": False},
                                verify=TLS_VERIFY, timeout=15)
                if d == "revoke" else
                requests.post(f"{base}/admin/users/{u['id']}/restore", headers=h, verify=TLS_VERIFY, timeout=15)).raise_for_status())


def sync_portainer(c):
    base = url("PORTAINER_URL") + "/api"
    h = {"X-API-Key": ENV["PORTAINER_API_KEY"]}
    for u in requests.get(f"{base}/users", headers=h, verify=TLS_VERIFY, timeout=15).json():
        uid = u["Username"].lower()
        if uid == "admin" or uid not in c.known:
            continue
        if c.allowed("portainer", uid):
            if u["Role"] != 1:
                c.act("portainer", uid, "nadanie roli admin", lambda u=u: requests.put(
                    f"{base}/users/{u['Id']}", headers=h, json={"role": 1}, verify=TLS_VERIFY, timeout=15).raise_for_status())
        elif uid not in PROTECT:
            c.act("portainer", uid, "revoke (usuniecie konta)", lambda u=u: requests.delete(
                f"{base}/users/{u['Id']}", headers=h, verify=TLS_VERIFY, timeout=15).raise_for_status())


def sync_jenkins(c):
    base = url("JENKINS_URL")
    s = requests.Session()
    admin = ENV.get("JENKINS_USER", "admin")
    s.auth = (admin, ENV["JENKINS_TOKEN"])
    s.verify = TLS_VERIFY
    # asynchPeople jest asynchroniczne - sprawdzamy bezposrednio konta znanych tozsamosci
    for uid in sorted(c.known):
        if uid == admin.lower() or c.allowed("jenkins", uid) or uid in PROTECT:
            continue
        if s.get(f"{base}/user/{uid}/api/json", timeout=15).status_code != 200:
            continue

        def run(uid=uid):
            crumb = s.get(f"{base}/crumbIssuer/api/json", timeout=15).json()
            s.post(f"{base}/user/{uid}/doDelete", headers={crumb["crumbRequestField"]: crumb["crumb"]},
                   timeout=15).raise_for_status()
        c.act("jenkins", uid, "revoke (usuniecie konta)", run)


def sync_proxmox(c):
    realm = "@" + ENV.get("PROXMOX_REALM", "authelia")
    base = url("PROXMOX_URL") + "/api2/json"
    h = {"Authorization": "PVEAPIToken=" + ENV["PROXMOX_TOKEN"]}
    for u in requests.get(f"{base}/access/users", headers=h, verify=TLS_VERIFY, timeout=15).json()["data"]:
        if not u["userid"].endswith(realm):
            continue
        uid = u["userid"].rsplit("@", 1)[0].lower()
        d = c.decide("proxmox", uid, bool(u.get("enable", 1)))
        if d:
            c.act("proxmox", uid, d, lambda u=u, d=d: requests.put(
                f"{base}/access/users/{u['userid']}", headers=h, verify=TLS_VERIFY, timeout=15,
                data={"enable": 0 if d == "revoke" else 1}).raise_for_status())


def sync_ghostfolio(c):
    with psycopg.connect(ENV["GHOSTFOLIO_DB_URL"], connect_timeout=15) as con:
        rows = con.execute("""select id, role, "thirdPartyId" from "User" where provider = 'OIDC'""").fetchall()
        for gid, role, sub in rows:
            uid = c.subs.get(sub or "")
            d = c.decide("ghostfolio", uid, role != "INACTIVE")
            if d == "revoke" and role == "ADMIN":
                log(f"ghostfolio: {uid} to administrator Ghostfolio - nie blokuje automatycznie")
                continue
            if d:
                # rola INACTIVE blokuje kazde zadanie (jwt/api-key strategy), dane zostaja
                c.act("ghostfolio", uid, d, lambda gid=gid, d=d: con.execute(
                    """update "User" set role = %s where id = %s""",
                    ("INACTIVE" if d == "revoke" else "USER", gid)))
        con.commit()


def apps_vm(args):
    script = open("/app/apps_vm.py").read()
    cmd = ["ssh", "-i", "/ssh/id_ed25519", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new",
           "-o", "UserKnownHostsFile=/state/known_hosts", ENV["APPS_SSH_TARGET"],
           "python3 - " + shlex.quote(json.dumps(args))]
    r = subprocess.run(cmd, input=script, capture_output=True, text=True, timeout=60)
    if r.returncode != 0:
        raise RuntimeError(r.stderr.strip()[-500:])
    return json.loads(r.stdout)


def sync_trek_2fauth(c):
    paths = {"trek_db": ENV.get("TREK_DB", ""), "2fauth_dir": ENV.get("TWOFAUTH_DIR", "")}
    data = apps_vm(paths)
    todo = {"trek": [], "2fauth": []}
    # Trek i 2FAuth nie maja blokady konta: zablokowanemu uzytkownikowi przy kazdym przebiegu
    # uniewazniamy sesje/tokeny (nowe logowanie i tak odrzuca Authelia).
    for app, key in (("trek", "trek"), ("2fauth", "2fauth")):
        for u in data[key]:
            uid = c.subs.get(u["sub"] or "")
            if uid and uid in c.known and not c.allowed(app, uid) and uid not in PROTECT:
                todo[key].append(u["id"])
    if todo["trek"] or todo["2fauth"]:
        if DRY:
            log(f"trek/2fauth: uniewaznilbym sesje {todo}")
            return
        done = apps_vm({**paths, **todo})["done"]
        for k, v in done.items():
            if any(v.values()):
                log(f"{k}: uniewaznione {v}")
                c.actions += 1


_VW_COOKIE = {}


def sync_vaultwarden(c):
    base = url("VAULTWARDEN_URL") + "/admin"
    s = requests.Session()
    s.verify = TLS_VERIFY

    def login():
        r = s.post(base, data={"token": ENV["VAULTWARDEN_ADMIN_TOKEN"]}, allow_redirects=False, timeout=15)
        # ciasteczko VW_ADMIN ma flage Secure (DOMAIN=https) - przy http trzeba je przekazac recznie
        cookie = r.cookies.get("VW_ADMIN") or next(
            (h.split(";", 1)[0].split("=", 1)[1] for h in r.raw.headers.getlist("Set-Cookie")
             if h.startswith("VW_ADMIN=")), None)
        if not cookie:
            raise RuntimeError(f"logowanie do panelu admina nieudane (HTTP {r.status_code})")
        _VW_COOKIE["v"] = cookie

    # sesja admina (ADMIN_SESSION_LIFETIME) jest wielokrotnie uzywana - logowanie ma limit prob
    if "v" not in _VW_COOKIE:
        login()
    h = lambda: {"Cookie": f"VW_ADMIN={_VW_COOKIE['v']}", "Content-Type": "application/json"}
    users = s.get(f"{base}/users", headers=h(), timeout=15)
    if users.status_code == 401:
        login()
        users = s.get(f"{base}/users", headers=h(), timeout=15)
    users.raise_for_status()
    for u in users.json():
        # dopasowanie po emailu - zakladamy, ze konta powstaja tylko przez SSO
        uid = c.by_email(u.get("email"))
        d = c.decide("vaultwarden", uid, bool(u.get("userEnabled")))
        if d:
            # disable = blokada logowania + wylogowanie wszystkich urzadzen; sejf zostaje
            c.act("vaultwarden", uid, d, lambda u=u, d=d: s.post(
                f"{base}/users/{u['id']}/{'disable' if d == 'revoke' else 'enable'}",
                headers=h(), data="{}", timeout=15).raise_for_status())


# aplikacja jest synchronizowana tylko, gdy ustawiona jest jej zmienna
APPS = [(fn, var) for fn, var in (
    (sync_grafana, "GRAFANA_URL"), (sync_jellyfin, "JELLYFIN_URL"), (sync_homeassistant, "HA_URL"),
    (sync_immich, "IMMICH_URL"), (sync_portainer, "PORTAINER_URL"), (sync_jenkins, "JENKINS_URL"),
    (sync_proxmox, "PROXMOX_URL"), (sync_ghostfolio, "GHOSTFOLIO_DB_URL"),
    (sync_trek_2fauth, "APPS_SSH_TARGET"), (sync_vaultwarden, "VAULTWARDEN_URL")) if ENV.get(var)]


def run_once():
    state = load_state()
    users = lldap_users()
    if not users:
        log("LLDAP zwrocil 0 uzytkownikow - pomijam przebieg (ochrona przed masowa blokada)")
        return
    c = Ctx(users, authelia_subs(), state)
    for fn, _ in APPS:
        try:
            fn(c)
        except Exception as e:  # jedna aplikacja nie blokuje reszty
            log(f"{fn.__name__}: BLAD {e!r}")
            traceback.print_exc()
    save_state(state)
    log(f"przebieg zakonczony, akcji: {c.actions}")


if __name__ == "__main__":
    log(f"start, interwal {INTERVAL}s, chronione: {sorted(PROTECT)}, "
        f"aplikacje: {[fn.__name__[5:] for fn, _ in APPS]}")
    while True:
        try:
            run_once()
        except Exception as e:
            log(f"BLAD przebiegu: {e!r}")
            traceback.print_exc()
        time.sleep(INTERVAL)
