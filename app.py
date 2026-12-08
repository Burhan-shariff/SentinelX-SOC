import os, json, platform, secrets, subprocess, time
from datetime import datetime, timezone
from pathlib import Path
from functools import wraps
from flask import Flask, render_template, request, redirect, url_for, session, flash, jsonify, abort
from werkzeug.security import generate_password_hash, check_password_hash
from database import init_db, get_db
from detector import detect, correlate_auth_failures

app = Flask(__name__)


def load_secret():
    """SENTINELX_SECRET if set, else a random key generated once and kept in .secret_key (git-ignored)."""
    env = os.environ.get("SENTINELX_SECRET")
    if env:
        return env
    f = Path(__file__).with_name(".secret_key")
    if not f.exists():
        f.write_text(secrets.token_hex(32))
        try: f.chmod(0o600)
        except OSError: pass
    return f.read_text().strip()


app.secret_key = load_secret()
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax", MAX_CONTENT_LENGTH=1_000_000)
init_db()
ROLES = ("admin", "analyst", "viewer")

def user():
    if "uid" not in session: return None
    db=get_db(); u=db.execute("SELECT id,username,role FROM users WHERE id=?",(session["uid"],)).fetchone(); db.close()
    return u

def login_required(fn):
    @wraps(fn)
    def w(*a,**kw):
        if not user(): return redirect(url_for("login"))
        return fn(*a,**kw)
    return w

def allow(*roles):
    def deco(fn):
        @wraps(fn)
        def w(*a,**kw):
            u=user()
            if not u: return redirect(url_for("login"))
            if u["role"] not in roles: abort(403)
            return fn(*a,**kw)
        return w
    return deco

def log_action(action, detail="", uid=None):
    if uid is None:
        u = user(); uid = u["id"] if u else None
    db=get_db(); db.execute("INSERT INTO audit_log(user_id,action,detail,created_at) VALUES(?,?,?,?)",
      (uid,action,detail[:300],now())); db.commit(); db.close()

def now(): return datetime.now(timezone.utc).isoformat()

def add_event(source, kind, level, details, origin="simulation", ip="", created_at=None):
    created_at = created_at or now()
    db=get_db()
    cur=db.execute("INSERT INTO events(source,event_type,level,details,origin,source_ip,created_at) VALUES(?,?,?,?,?,?,?)",
      (source,kind,level,details,origin,ip,created_at))
    eid=cur.lastrowid; db.commit()
    finding=detect(kind,details,level) or correlate_auth_failures(db,source,ip,created_at)
    if finding:
        db.execute("INSERT INTO alerts(event_id,title,description,severity,status,created_at) VALUES(?,?,?,?,?,?)",
          (eid,finding["title"],finding["description"],finding["severity"],"Open",now())); db.commit()
    db.close()


# ---- CSRF protection (session token checked on every POST) ----
def csrf_token():
    if "csrf" not in session: session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]

@app.before_request
def check_csrf():
    if request.method == "POST":
        sent = request.form.get("csrf_token", "")
        if not sent or not secrets.compare_digest(sent, session.get("csrf", "")):
            abort(400, description="Invalid or missing CSRF token. Reload the page and try again.")

@app.after_request
def security_headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "same-origin"
    resp.headers["Content-Security-Policy"] = ("default-src 'self'; script-src 'self' https://cdn.jsdelivr.net; "
                                               "style-src 'self'; img-src 'self' data:; frame-ancestors 'none'")
    resp.headers["Cache-Control"] = "no-store"
    return resp


# ---- login throttling (in-memory; resets on restart) ----
FAILS = {}
MAX_FAILS, LOCK_SECONDS = 5, 300

def locked(key):
    rec = FAILS.get(key)
    if not rec: return False
    if time.time() - rec[1] > LOCK_SECONDS: FAILS.pop(key, None); return False
    return rec[0] >= MAX_FAILS

@app.context_processor
def inject(): return {"logged_user":user(), "csrf_field":lambda: __import__("markupsafe").Markup(f'<input type="hidden" name="csrf_token" value="{csrf_token()}">')}

@app.route("/")
def home(): return redirect(url_for("dashboard") if user() else url_for("login"))

@app.route("/setup",methods=["GET","POST"])
def setup():
    db=get_db(); n=db.execute("SELECT COUNT(*) FROM users").fetchone()[0]; db.close()
    if n: return redirect(url_for("login"))
    if request.method=="POST":
        name=request.form.get("username","").strip(); pw=request.form.get("password","")
        if len(name)<3 or len(pw)<12: flash("Username must be 3+ characters and password at least 12 characters.","error")
        else:
            db=get_db(); db.execute("INSERT INTO users(username,password_hash,role,created_at) VALUES(?,?,?,?)",(name,generate_password_hash(pw),"admin",now())); db.commit(); db.close()
            flash("Administrator created. Sign in now.","success"); return redirect(url_for("login"))
    return render_template("setup.html")

@app.route("/login",methods=["GET","POST"])
def login():
    if user(): return redirect(url_for("dashboard"))
    if request.method=="POST":
        name=request.form.get("username","").strip(); key=(request.remote_addr,name.lower())
        if locked(key):
            flash("Too many failed attempts. Try again in a few minutes.","error"); return render_template("login.html"),429
        db=get_db(); u=db.execute("SELECT * FROM users WHERE username=?",(name,)).fetchone(); db.close()
        if u and check_password_hash(u["password_hash"],request.form.get("password","")):
            FAILS.pop(key,None); session.clear(); session["uid"]=u["id"]; log_action("login",uid=u["id"]); return redirect(url_for("dashboard"))
        rec=FAILS.get(key,[0,0]); FAILS[key]=[rec[0]+1,time.time()]
        log_action("login_failed",name[:60],uid=u["id"] if u else None)
        flash("Invalid username or password.","error")
    return render_template("login.html")

@app.route("/logout",methods=["POST"])
@login_required
def logout():
    log_action("logout"); session.clear(); return redirect(url_for("login"))

@app.route("/dashboard")
@login_required
def dashboard():
    db=get_db()
    stats=[db.execute("SELECT COUNT(*) FROM events").fetchone()[0],
      db.execute("SELECT COUNT(*) FROM alerts WHERE status='Open'").fetchone()[0],
      db.execute("SELECT COUNT(*) FROM alerts WHERE severity='Critical' AND status='Open'").fetchone()[0],
      db.execute("SELECT COUNT(*) FROM incidents WHERE status!='Resolved'").fetchone()[0]]
    recent=db.execute("SELECT e.*,a.severity alert_severity FROM events e LEFT JOIN alerts a ON a.event_id=e.id ORDER BY e.id DESC LIMIT 10").fetchall()
    sev=db.execute("SELECT severity,COUNT(*) count FROM alerts WHERE status='Open' GROUP BY severity").fetchall(); sev=[dict(r) for r in sev]; db.close()
    return render_template("dashboard.html",stats=stats,recent=recent,severity=sev)

@app.route("/events")
@login_required
def events():
    db=get_db(); rows=db.execute("SELECT * FROM events ORDER BY id DESC LIMIT 250").fetchall(); db.close()
    return render_template("events.html",rows=rows)

@app.route("/alerts")
@login_required
def alerts():
    db=get_db(); rows=db.execute("SELECT a.*,e.event_type,e.source FROM alerts a JOIN events e ON e.id=a.event_id ORDER BY a.id DESC").fetchall(); db.close()
    return render_template("alerts.html",rows=rows)

@app.route("/incidents")
@login_required
def incidents():
    db=get_db(); rows=db.execute("SELECT i.*,a.severity FROM incidents i JOIN alerts a ON a.id=i.alert_id ORDER BY i.id DESC").fetchall(); db.close()
    return render_template("incidents.html",rows=rows)

@app.route("/simulate",methods=["GET","POST"])
@allow("admin","analyst")
def simulate():
    if request.method=="POST":
        key=request.form.get("scenario")
        data={
          "failed":("authentication","Repeated failed login attempts","Warning","Eight synthetic authentication failures from reserved TEST-NET IP 192.0.2.44",8),
          "process":("endpoint","Unusual process activity","Warning","Synthetic unusual process event for detection-rule testing",1),
          "privilege":("system","Privilege change detected","Warning","Synthetic privilege-change event for incident workflow testing",1)}
        if key not in data: abort(400)
        src,kind,level,detail,count=data[key]
        for _ in range(count): add_event(src,kind,level,detail,ip="192.0.2.44" if key=="failed" else "127.0.0.1")
        log_action("simulation",key); flash(f"Created {count} synthetic event(s).","success"); return redirect(url_for("events"))
    return render_template("simulate.html")

def import_windows_events(data):
    """Insert parsed Windows events, skipping ones already imported. Returns count added."""
    added = 0
    db = get_db()
    for e in data:
        source = str(e.get("ProviderName") or "Windows System")
        kind = "Windows Event ID " + str(e.get("Id", "?"))
        stamp = str(e.get("Time") or "") or None
        if stamp and db.execute("SELECT 1 FROM events WHERE origin='windows' AND source=? AND event_type=? AND created_at=?",
                                (source, kind, stamp)).fetchone():
            continue
        add_event(source, kind, str(e.get("LevelDisplayName") or "Information"),
                  str(e.get("Message") or "")[:1500], "windows", created_at=stamp)
        added += 1
    db.close()
    return added

@app.route("/collect",methods=["POST"])
@allow("admin","analyst")
def collect():
    if platform.system()!="Windows":
        flash("Windows Event Log collection is available on Windows only.","error"); return redirect(url_for("events"))
    ps=("$e=Get-WinEvent -LogName System -MaxEvents 25 -ErrorAction Stop | "
        "Select-Object Id,LevelDisplayName,ProviderName,Message,@{n='Time';e={$_.TimeCreated.ToUniversalTime().ToString('o')}}; "
        "$e | ConvertTo-Json -Compress")
    try:
        r=subprocess.run(["powershell","-NoProfile","-NonInteractive","-Command",ps],capture_output=True,text=True,timeout=20,check=True)
        data=json.loads(r.stdout) if r.stdout.strip() else []
        if isinstance(data,dict): data=[data]
        added=import_windows_events(data)
        log_action("windows_log_import",f"{added}/{len(data)}"); flash(f"Imported {added} new Windows System event(s) ({len(data)-added} already present).","success")
    except Exception as ex: flash("Could not read Windows System log: "+str(ex)[:180],"error")
    return redirect(url_for("events"))

@app.route("/incidents/create/<int:aid>",methods=["POST"])
@allow("admin","analyst")
def create_incident(aid):
    db=get_db(); a=db.execute("SELECT * FROM alerts WHERE id=?",(aid,)).fetchone()
    if not a: db.close(); abort(404)
    if db.execute("SELECT 1 FROM incidents WHERE alert_id=?",(aid,)).fetchone():
        db.close(); flash("An incident already exists for this alert.","error"); return redirect(url_for("incidents"))
    db.execute("INSERT INTO incidents(alert_id,title,description,status,assigned_to,created_at) VALUES(?,?,?,?,?,?)",(aid,a["title"],a["description"],"Open",user()["username"],now()))
    db.execute("UPDATE alerts SET status='Investigating' WHERE id=?",(aid,)); db.commit(); db.close(); log_action("incident_created",str(aid)); flash("Incident created.","success")
    return redirect(url_for("incidents"))

@app.route("/incidents/<int:iid>/status",methods=["POST"])
@allow("admin","analyst")
def incident_status(iid):
    status=request.form.get("status")
    if status not in ("Open","Investigating","Resolved"): abort(400)
    db=get_db(); cur=db.execute("UPDATE incidents SET status=? WHERE id=?",(status,iid)); db.commit(); db.close()
    if not cur.rowcount: abort(404)
    log_action("incident_updated",f"{iid}:{status}")
    return redirect(url_for("incidents"))

@app.route("/users",methods=["GET","POST"])
@allow("admin")
def users():
    db=get_db()
    if request.method=="POST":
        name=request.form.get("username","").strip(); pw=request.form.get("password",""); role=request.form.get("role","")
        if len(name)<3 or len(pw)<12 or role not in ROLES: flash("Check username, password length (12+) and role.","error")
        else:
            try:
                db.execute("INSERT INTO users(username,password_hash,role,created_at) VALUES(?,?,?,?)",(name,generate_password_hash(pw),role,now())); db.commit(); log_action("user_created",name); flash("User created.","success")
            except Exception: flash("Username already exists or could not be created.","error")
    rows=db.execute("SELECT id,username,role,created_at FROM users ORDER BY id").fetchall(); db.close()
    return render_template("users.html",rows=rows)

@app.route("/reports")
@login_required
def reports():
    db=get_db(); counts=[db.execute("SELECT COUNT(*) FROM events").fetchone()[0],db.execute("SELECT COUNT(*) FROM alerts").fetchone()[0],db.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]]; db.close()
    return render_template("reports.html",counts=counts)

@app.route("/api/summary")
@login_required
def summary():
    db=get_db(); out={"events":db.execute("SELECT COUNT(*) FROM events").fetchone()[0],"open_alerts":db.execute("SELECT COUNT(*) FROM alerts WHERE status='Open'").fetchone()[0],"active_incidents":db.execute("SELECT COUNT(*) FROM incidents WHERE status!='Resolved'").fetchone()[0]}; db.close(); return jsonify(out)

@app.errorhandler(400)
def bad_request(e): return render_template("error.html",code=400,message=getattr(e,"description","Bad request.")),400
@app.errorhandler(403)
def forbidden(e): return render_template("error.html",code=403,message="Your account does not have permission to access this page."),403
@app.errorhandler(404)
def missing(e): return render_template("error.html",code=404,message="The requested resource was not found."),404

if __name__=="__main__":
    app.run(host="127.0.0.1",port=5000,debug=False)
