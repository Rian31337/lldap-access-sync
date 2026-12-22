# Uruchamiany przez SSH na hoscie z aplikacjami (python3 hosta): lista kont SSO w Trek/2FAuth + uniewaznianie sesji.
import glob, json, os, re, sqlite3, sys, datetime
args = json.loads(sys.argv[1]) if len(sys.argv) > 1 else {}
out = {"trek": [], "2fauth": [], "done": {}}
now = datetime.datetime.now(datetime.timezone.utc).isoformat()

if args.get("trek_db"):
    t = sqlite3.connect(args["trek_db"], timeout=15)
    out["trek"] = [{"id": r[0], "username": r[1], "sub": r[2]} for r in t.execute("select id, username, oidc_sub from users where oidc_sub is not null")]
    for uid in args.get("trek", []):
        s = t.execute("update user_sessions set revoked_at=? where user_id=? and revoked_at is null", (now, uid)).rowcount
        o = t.execute("update oauth_tokens set revoked_at=? where user_id=? and revoked_at is null", (now, uid)).rowcount
        m = t.execute("delete from mcp_tokens where user_id=?", (uid,)).rowcount
        out["done"][f"trek:{uid}"] = {"sessions": s, "oauth_tokens": o, "mcp_tokens": m}
    t.commit()

if args.get("2fauth_dir"):
    f = sqlite3.connect(os.path.join(args["2fauth_dir"], "database.sqlite"), timeout=15)
    out["2fauth"] = [{"id": r[0], "sub": r[1]} for r in f.execute("select id, oauth_id from users where oauth_provider='openid'")]
    for uid in args.get("2fauth", []):
        a = f.execute("update oauth_access_tokens set revoked=1 where user_id=? and revoked=0", (uid,)).rowcount
        f.execute("update users set remember_token=null where id=?", (uid,))
        files = 0
        for p in glob.glob(os.path.join(args["2fauth_dir"], "storage/framework/sessions/*")):
            try:
                s = open(p, errors="ignore").read()
            except OSError:
                continue
            if re.search(r'login_web_[0-9a-f]+";i:%d;' % uid, s):
                os.remove(p)
                files += 1
        out["done"][f"2fauth:{uid}"] = {"tokens": a, "session_files": files}
    f.commit()

print(json.dumps(out))
