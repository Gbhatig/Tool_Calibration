import os, sqlite3, json, secrets, io, csv, bcrypt, sys, smtplib
from urllib.parse import urlparse
from datetime import datetime, timedelta, date, timezone
from zoneinfo import ZoneInfo
from uuid import uuid4
from email.message import EmailMessage
from flask import *
from itsdangerous import URLSafeTimedSerializer
from dateutil.relativedelta import relativedelta
from PIL import Image
from pypdf import PdfReader

app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.environ.get("SECRET") or secrets.token_hex(32),
    MAX_CONTENT_LENGTH=16 * 1024**2,
    PERMANENT_SESSION_LIFETIME=1800,
    SESSION_COOKIE_SAMESITE="Strict",
)
sign = URLSafeTimedSerializer(app.secret_key)


def uid():
    return str(uuid4())


def now():
    return datetime.now(timezone.utc).isoformat()


def today():
    return datetime.now(ZoneInfo(os.getenv("PLANT_TZ", "UTC"))).date()


def connect():
    d = sqlite3.connect(os.getenv("DB", "plant.db"))
    d.row_factory = sqlite3.Row
    d.execute("pragma foreign_keys=on")
    return d


with connect() as d:
    d.executescript("""
 create table if not exists users(id primary key,name,email unique,department,role,password,active default 1);
 create table if not exists assets(id primary key,code unique,serial unique,data,hold,archived,created,updated);
 create table if not exists docs(id primary key,asset references assets(id),number,day,result,lab,notes,uploader references users(id),uploaded,state,reason,reviewer,reviewed,mime,body blob);
 create table if not exists history(id primary key,asset references assets(id),doc unique references docs(id),day,due,result,created);
 create table if not exists audit(id primary key,actor,action,entity,before,after,stamp);
 create table if not exists notices(id primary key,key unique,email,message,status,stamp);
 """)
    for table in ("history", "audit"):
        for op in ("update", "delete"):
            d.execute(
                f"create trigger if not exists lock_{table}_{op} before {op} on {table} begin select raise(abort,'Immutable'); end"
            )
    if not d.execute("select count(*) from users").fetchone()[0]:
        pw = os.environ["ADMIN_PASSWORD"].encode()
        assert 12 <= len(pw) <= 72
        d.execute(
            "insert into users values(?,?,?,?,?,?,1)",
            (
                uid(),
                "Administrator",
                os.getenv("ADMIN_EMAIL", "admin@example.org"),
                "Quality",
                "Admin",
                bcrypt.hashpw(pw, bcrypt.gensalt()),
            ),
        )


def sql(q, *args):
    return g.db.execute(q, args)


def one(q, *args):
    return sql(q, *args).fetchone()


def log(action, key, before=None, after=None):
    sql(
        "insert into audit values(?,?,?,?,?,?,?)",
        uid(),
        g.user["id"],
        action,
        key,
        json.dumps(before),
        json.dumps(after),
        now(),
    )


@app.before_request
def start():
    g.db = connect()
    if request.method == "POST":
        if request.form.get("csrf") != session.get("csrf", "missing"):
            abort(403)
        sql("begin immediate")
    session.setdefault("csrf", uid())
    g.user = one("select * from users where active and id=?", session.get("id"))
    if not g.user and request.endpoint != "login":
        return redirect("/login")
    g.manager = g.user and g.user["role"] != "Technician"
    g.admin = g.user and g.user["role"] == "Admin"


@app.teardown_request
def end(e):
    if "db" in g:
        g.db.close()


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        u = one("select * from users where active and email=?", field("email"))
        if u and bcrypt.checkpw(password(), u["password"]):
            session.clear()
            session.permanent = True
            session["id"] = u["id"]
            return redirect("/")
        flash("Invalid credentials")
    return render_template("main.html", page="Login")


def field(k):
    v = request.form.get(k, "").strip()
    if not v:
        abort(400, "Required field " + k)
    return v


def password():
    p = request.form["password"].encode()
    if not 12 <= len(p) <= 72 or len(p.decode()) < 12:
        abort(400, "Use at least 12 characters and at most 72 bytes")
    return p


fields = "name manufacturer model least_count range acceptance_criteria location department custodian source vendor priority frequency unit remarks".split()
options = dict(
    source=["Internal", "External"],
    priority=["Medium", "High", "Low"],
    unit=["Months", "Days", "Years"],
    role=["Technician", "Quality Manager", "Admin"],
    result=["Pass", "Adjusted & Pass", "Fail"],
)


def priority_for(freq, unit):
    months = freq * 12 if unit == "Years" else freq / 30 if unit == "Days" else freq
    return "High" if months <= 3 else "Medium" if months <= 6 else "Low"


def assets():
    for r in sql("select * from assets order by code"):
        a = dict(r)
        a.update(json.loads(a.pop("data")))
        h = one(
            "select * from history where asset=? order by created desc limit 1", a["id"]
        )
        a["due"] = h["due"] if h else ""
        n = (date.fromisoformat(a["due"]) - today()).days if h else None
        a["status"] = a["hold"] or (
            "Pending Verification"
            if not h
            else "Overdue" if n <= 0 else "Due Soon" if n <= 30 else "Calibrated"
        )
        yield a


def queue(key, email, message):
    sql(
        "insert or ignore into notices values(?,?,?,?,'Queued',?)",
        uid(),
        key + email,
        email,
        message,
        now(),
    )


def message(a):
    return (
        f"{a['code']} · {a['name']} | Serial {a['serial'] or '—'} | {a['location']} | Due {a['due']}\n"
        + os.getenv("BASE_URL", "http://localhost:5000")
        + "/Instrument/"
        + a["id"]
    )


def validate_doc_file(storage):
    """Read and validate an uploaded PDF, JPEG, or PNG certificate."""
    body = storage.read()
    if len(body) > 15 * 1024**2:
        abort(413)
    try:
        if body.startswith(b"%PDF-"):
            assert len(PdfReader(io.BytesIO(body)).pages)
            return "application/pdf", body
        im = Image.open(io.BytesIO(body))
        mime = {"JPEG": "image/jpeg", "PNG": "image/png"}[im.format]
        im.verify()
        return mime, body
    except Exception:
        abort(400, "Invalid PDF, JPG or PNG")


def try_checkout(a, lab, sent, ret):
    """Check out an instrument unless doing so puts every same-named unit under calibration."""
    same = [
        x
        for x in assets()
        if not x["archived"]
        and x["name"].strip().lower() == a["name"].strip().lower()
    ]
    if len(same) > 1 and all(
        x["id"] == a["id"] or x["hold"] == "Under Calibration" for x in same
    ):
        msg = (
            f"Cannot send {a['code']} ({a['name']}) for calibration: "
            "not all units of the same instrument can be under calibration at once."
        )
        flash(msg, "error")
        key = f"checkout-limit:{a['id']}:{now()}"
        for u in sql("select * from users where active"):
            if (
                u["id"] in (g.user["id"], a["custodian"])
                or u["role"] == "Quality Manager"
                and u["department"] == a["department"]
                or u["role"] == "Admin"
            ):
                queue(key, u["email"], msg + "\n" + message(a))
        log("checkout_blocked", a["id"], a, dict(reason=msg))
        return False
    change = dict(
        lab=lab,
        sent_date=sent.isoformat(),
        return_date=ret.isoformat(),
    )
    sql("update assets set hold=?,updated=? where id=?", "Under Calibration", now(), a["id"])
    log("checkout", a["id"], a, change)
    return True


def submit_doc(a, number, day, result, lab, notes, mime, body):
    """Record a pending calibration certificate and quarantine immediately on failure."""
    doc = uid()
    sql(
        "insert into docs values(?,?,?,?,?,?,?,?,?,'Pending',null,null,null,?,?)",
        doc,
        a["id"],
        number,
        day.isoformat(),
        result,
        lab,
        notes,
        g.user["id"],
        now(),
        mime,
        body,
    )
    hold = "Out of Service" if result == "Fail" else a["hold"]
    sql("update assets set hold=?,updated=? where id=?", hold, now(), a["id"])
    log("upload", a["id"], a, dict(doc=doc, result=result))


@app.post("/action/<op>")
@app.post("/action/<op>/<id>")
def action(op, id=None):
    if op == "logout":
        session.clear()
        return redirect("/login")
    if not g.manager and op not in ("checkout", "upload", "bulk_calibrate"):
        abort(403)
    a = next((x for x in assets() if x["id"] == id), None)
    if a and a["archived"]:
        abort(409)
    dest = "/Instrument/" + str(id)
    change = {}
    hold = None
    if op == "user":
        if not g.admin:
            abort(403)
        role = field("role")
        if role not in options["role"]:
            abort(400)
        id = uid()
        sql(
            "insert into users values(?,?,?,?,?,?,1)",
            id,
            field("name"),
            field("email"),
            field("department"),
            role,
            bcrypt.hashpw(password(), bcrypt.gensalt()),
        )
        change = dict(email=field("email"), role=role)
        dest = "/Users"
    elif op == "save":
        data = {k: request.form.get(k, "").strip() for k in fields}
        for k in "name acceptance_criteria department location custodian".split():
            field(k)
        for k in ("source", "unit"):
            if data[k] not in options[k]:
                abort(400)
        if (
            not one("select id from users where id=? and active", field("custodian"))
            or not field("frequency").isdigit()
            or not 1 <= int(field("frequency")) <= 3650
        ):
            abort(400)
        data["priority"] = priority_for(int(data["frequency"]), data["unit"])
        args = (
            field("code"),
            request.form.get("serial", "").strip() or None,
            json.dumps(data),
        )
        if a:
            sql(
                "update assets set code=?,serial=?,data=?,updated=? where id=?",
                *args,
                now(),
                id,
            )
        else:
            id = uid()
            sql(
                "insert into assets values(?,?,?,?,null,null,?,?)",
                id,
                *args,
                now(),
                now(),
            )
        dest = "/Instrument/" + id
        change = dict(data, code=args[0], serial=args[1])
    elif op == "bulk_calibrate":
        mode = field("mode")
        ids = request.form.getlist("asset_id")
        if not ids:
            flash("Select at least one instrument.", "error")
            return redirect("/")
        by_id = {x["id"]: x for x in assets()}
        targets = []
        for aid in ids:
            item = by_id.get(aid)
            if (
                not item
                or item["archived"]
                or one("select id from docs where asset=? and state='Pending'", aid)
            ):
                abort(409)
            targets.append(item)
        count = 0
        row_labs = {}
        for item in targets:
            rl = request.form.get(f"lab_{item['id']}", "").strip()
            if rl == "__other__":
                rl = request.form.get(f"lab_other_{item['id']}", "").strip()
            rl = rl or request.form.get("lab", "").strip()
            if not rl:
                flash(f"Select a calibration lab for {item['code']}.", "error")
                return redirect("/")
            row_labs[item["id"]] = rl
        if mode == "checkout":
            sent = date.fromisoformat(field("sent_date"))
            ret = date.fromisoformat(field("return_date"))
            if ret < sent:
                abort(400, "Return date cannot be before sent date")
            for item in targets:
                if item["hold"] in ("Under Calibration", "Out of Service"):
                    abort(409)
                if try_checkout(item, row_labs[item["id"]], sent, ret):
                    count += 1
            if count:
                flash(f"Checked out {count} instrument(s) for calibration.", "ok")
        elif mode == "upload":
            day = date.fromisoformat(field("day"))
            result = field("result")
            number = field("number")
            notes = request.form.get("notes")
            if day > today() or result not in options["result"]:
                abort(400)
            mime, body = validate_doc_file(request.files["file"])
            for item in targets:
                last = one("select max(day) from history where asset=?", item["id"])[0]
                if last and day.isoformat() < last:
                    flash(
                        f"Skipped {item['code']}: calibration date {day.isoformat()} is earlier than verified history ({last}).",
                        "error",
                    )
                    continue
                submit_doc(
                    item, number, day, result, row_labs[item["id"]], notes, mime, body
                )
                count += 1
            if count:
                flash(
                    f"Uploaded certificate for {count} instrument(s) (pending verification).",
                    "ok",
                )
        else:
            abort(400)
        g.db.commit()
        return redirect("/")
    elif not a:
        abort(404)
    elif op == "delete":
        if not g.admin or one("select id from docs where asset=?", id):
            abort(403)
        sql("delete from assets where id=?", id)
        dest = "/Register"
    elif op in ("retire", "quarantine", "checkout", "upload"):
        if one("select id from docs where asset=? and state='Pending'", id):
            abort(409, "Review pending document first")
        if op == "checkout":
            if a["hold"] in ("Under Calibration", "Out of Service"):
                abort(409)
            sent = date.fromisoformat(field("sent_date"))
            ret = date.fromisoformat(field("return_date"))
            if ret < sent:
                abort(400, "Return date cannot be before sent date")
            try_checkout(a, field("lab"), sent, ret)
            g.db.commit()
            return redirect(dest)
        elif op == "upload":
            day = date.fromisoformat(field("day"))
            last = one("select max(day) from history where asset=?", id)[0]
            if (
                day > today()
                or (last and day.isoformat() < last)
                or field("result") not in options["result"]
            ):
                abort(400)
            mime, body = validate_doc_file(request.files["file"])
            submit_doc(
                a,
                field("number"),
                day,
                field("result"),
                field("lab"),
                request.form.get("notes"),
                mime,
                body,
            )
            g.db.commit()
            return redirect(dest)
        else:
            change = dict(reason=field("reason"))
            hold = "Retired" if op == "retire" else "Out of Service"
            if op == "retire":
                sql("update assets set archived=? where id=?", now(), id)
    elif op in ("verify", "reject"):
        c = one(
            "select * from docs where asset=? and id=? and state='Pending'",
            id,
            field("doc"),
        )
        if not c:
            abort(409)
        reason = field("reason") if op == "reject" else None
        change = dict(doc=c["id"], reason=reason)
        sql(
            "update docs set state=?,reason=?,reviewer=?,reviewed=? where id=?",
            "Rejected" if reason else "Verified",
            reason,
            g.user["id"],
            now(),
            c["id"],
        )
        if reason:
            hold = a["hold"]
            queue(
                c["id"],
                one("select email from users where id=?", c["uploader"])[0],
                "Certificate rejected. Please resubmit. " + reason + "\n" + message(a),
            )
        else:
            due = date.fromisoformat(c["day"]) + relativedelta(
                **{a["unit"].lower(): int(a["frequency"])}
            )
            sql(
                "insert into history values(?,?,?,?,?,?,?)",
                uid(),
                id,
                c["id"],
                c["day"],
                due.isoformat(),
                c["result"],
                now(),
            )
            if c["result"] == "Fail":
                hold = "Out of Service"
            change.update(due=str(due), result=c["result"])
    else:
        abort(404)
    if a and op not in ("save", "delete"):
        sql("update assets set hold=?,updated=? where id=?", hold, now(), id)
    log(op, id, a, change)
    g.db.commit()
    return redirect(dest)


@app.get("/file/<token>")
def file(token):
    try:
        key = sign.loads(token, max_age=300)
    except Exception:
        abort(403)
    c = one(
        "select id,asset,number,day,result,lab,notes,state,mime,body from docs where id=?",
        key,
    )
    if not c:
        abort(404)
    if request.args.get("raw"):
        return Response(
            c["body"],
            mimetype=c["mime"],
            headers={
                "Cache-Control": "private, no-store",
                "X-Content-Type-Options": "nosniff",
            },
        )
    a = next((x for x in assets() if x["id"] == c["asset"]), {})
    return render_template(
        "main.html",
        page="File",
        doc=c,
        a=a,
        raw_token=sign.dumps(c["id"]),
        back_url=f"/Instrument/{c['asset']}",
        today=today(),
    )


@app.errorhandler(sqlite3.IntegrityError)
def conflict(e):
    return "Duplicate or invalid record", 409


@app.get("/")
@app.get("/<page>")
@app.get("/<page>/<id>")
def view(page="Overview", id=None):
    if page == "Users" and not g.admin or page == "Audit" and not g.manager:
        abort(403)
    allrows = list(assets())
    users = {u["id"]: u["name"] for u in sql("select * from users")}
    a = next((x for x in allrows if x["id"] == id), {})
    if id and not a:
        abort(404)
    filters = "department location status priority custodian source".split()
    rows = [
        x
        for x in allrows
        if request.args.get("q", "").lower()
        in " ".join([x["code"], x["name"], x["serial"] or ""]).lower()
        and all(not request.args.get(k) or request.args[k] == x[k] for k in filters)
    ]
    if page == "CSV":
        buf = io.StringIO()
        w = csv.writer(buf)
        cols = ["code", "serial"] + fields + ["status", "due"]
        w.writerow(["#"] + cols)
        for i, x in enumerate(rows, 1):
            vals = [str(users.get(x[k], x[k]) or "") for k in cols]
            w.writerow(
                [i]
                + [("'" + v if v.startswith(("=", "+", "-", "@")) else v) for v in vals]
            )
        return Response(
            buf.getvalue(),
            mimetype="text/csv",
            headers={"Content-Disposition": "attachment; filename=register.csv"},
        )
    back_url = None
    ref = urlparse(request.referrer) if request.referrer else None
    if ref and ref.netloc == request.host:
        ref_rel = ref.path + ("?" + ref.query if ref.query else "")
        if page == "Instrument" and id and ref.path in ("/", "/Overview", "/Register", "/Verifications"):
            session[f"back_{id}"] = ref_rel
        elif page == "New" and ref.path in ("/", "/Overview", "/Register"):
            session["back_new"] = ref_rel
    if page == "Instrument" and id:
        back_url = session.get(f"back_{id}", "/Register")
    elif page == "Edit" and id:
        back_url = f"/Instrument/{id}"
    elif page == "New":
        back_url = session.get("back_new", "/Register")
    checkout = None
    if id and a.get("hold") == "Under Calibration":
        r = one(
            "select after from audit where entity=? and action='checkout' order by stamp desc limit 1",
            id,
        )
        if r:
            checkout = json.loads(r[0])
    docs = sql(
        (
            "select id,asset,number,day,result,lab,notes,state,reason,uploaded from docs where asset=? order by uploaded desc"
            if id
            else "select id,asset from docs where state='Pending'"
        ),
        *((id,) if id else ()),
    ).fetchall()
    active = [x for x in allrows if not x["archived"]]
    due_by_month = {}
    for x in sorted((x for x in active if x["due"]), key=lambda x: x["due"]):
        ym = x["due"][:7]
        if ym not in due_by_month:
            due_by_month[ym] = {
                "ym": ym,
                "label": date.fromisoformat(x["due"]).strftime("%B %Y"),
                "assets": [],
            }
        due_by_month[ym]["assets"].append(x)
    due_months = list(due_by_month.values())
    due_total = sum(len(m["assets"]) for m in due_months)
    labs = sorted(
        {
            x["vendor"].strip()
            for x in allrows
            if x.get("vendor") and x["vendor"].strip()
        }
        | {
            r[0].strip()
            for r in sql("select distinct lab from docs where lab is not null and lab != ''")
            if r[0].strip()
        }
        | {"In-House Metrology"}
    )
    return render_template(
        "main.html",
        **locals(),
        fields=fields,
        options=options,
        sql=sql,
        token=sign.dumps,
        today=today(),
    )


def alerts():
    g.db = connect()
    for a in assets():
        if a["hold"] or not a["due"]:
            continue
        n = (date.fromisoformat(a["due"]) - today()).days
        if n not in (30, 15, 7, 0, -1, -2) and not (n < 0 and n % 7 == 0):
            continue
        for u in sql("select * from users where active"):
            if (
                u["id"] == a["custodian"]
                or n <= 15
                and u["role"] == "Quality Manager"
                and u["department"] == a["department"]
                or n <= 7
                and u["role"] == "Admin"
            ):
                queue(
                    a["id"] + a["due"] + str(n),
                    u["email"],
                    ("Overdue" if n <= 0 else f"Due in {n} days") + "\n" + message(a),
                )
    g.db.commit()
    if os.getenv("SMTP_HOST"):
        sql("begin immediate")
        for r in sql("select * from notices where status!='Sent'").fetchall():
            m = EmailMessage()
            m["Subject"] = "Calibration notice"
            m["From"] = os.environ["SMTP_FROM"]
            m["To"] = r["email"]
            m.set_content(r["message"])
            try:
                with smtplib.SMTP_SSL(os.environ["SMTP_HOST"], 465, timeout=15) as s:
                    s.login(os.environ["SMTP_USER"], os.environ["SMTP_PASSWORD"])
                    s.send_message(m)
                state = "Sent"
            except Exception:
                state = "Failed"
            sql("update notices set status=?,stamp=? where id=?", state, now(), r["id"])
        g.db.commit()
    g.db.close()


if __name__ == "__main__":
    if "alerts" in sys.argv:
        with app.app_context():
            alerts()
    else:
        app.run()
