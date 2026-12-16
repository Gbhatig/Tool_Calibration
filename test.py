import os, tempfile

tmp = tempfile.TemporaryDirectory()
os.environ.update(
    DB=tmp.name + "/test.db",
    ADMIN_PASSWORD="testing-password",
    ADMIN_EMAIL="admin@example.org",
    SMTP_HOST="",
)
from app import *

app.testing = True
c = app.test_client()


def get(url):
    r = c.get(url)
    assert r.status_code == 200, url
    return r


def post(url, status=302, **data):
    with c.session_transaction() as s:
        data["csrf"] = s["csrf"]
    r = c.post(url, data=data)
    assert r.status_code == status, (url, r.data[:200])
    return r


get("/login")
post("/login", email="admin@example.org", password="testing-password")
for path in ["", "Register", "New", "Users", "Audit", "Verifications"]:
    get("/" + path)
owner = d.execute("select id from users").fetchone()[0]
data = dict(
    name="Gauge",
    code="M1",
    acceptance_criteria="1 mm",
    location="Lab",
    department="QA",
    source="Internal",
    priority="Low",
    frequency="1",
    unit="Months",
    custodian=owner,
)
path = post("/action/save", **data).location
key = path.split("/")[-1]
get(path)
get("/Edit/" + key)
post(
    "/action/user",
    name="Tech",
    role="Technician",
    email="t@example.org",
    password="testing-password",
    department="QA",
)
post("/action/checkout/" + key, sent_date="2024-01-01", return_date="2024-01-15", lab="Lab")


def upload(result):
    f = io.BytesIO()
    Image.new("RGB", (10, 10)).save(f, "PNG")
    f.seek(0)
    post(
        "/action/upload/" + key,
        day="2024-01-31",
        lab="Lab",
        result=result,
        number="123",
        file=(f, "test.png"),
    )
    get(path)
    get("/Verifications")
    doc = d.execute("select id from docs where state='Pending'").fetchone()[0]
    get("/file/" + sign.dumps(doc))
    return doc


doc = upload("Pass")
post("/action/reject/" + key, 400, doc=doc)
post("/action/reject/" + key, doc=doc, reason="Wrong serial")
assert b"Under Calibration" in get(path).data
post("/action/verify/" + key, doc=upload("Fail"))
assert d.execute("select hold from assets").fetchone()[0] == "Out of Service"
post("/action/verify/" + key, doc=upload("Pass"))
assert b"2024-02-29" in get(path).data
assert b"Overdue" in get("/").data
get("/Audit")
get("/Register")
get("/CSV")
post("/action/delete/" + key, 403)
with c.session_transaction() as s:
    s["id"] = d.execute("select id from users where role='Technician'").fetchone()[0]
post("/action/save", 403, **data)
assert c.get("/Audit").status_code == 403
import app as module

module.today = lambda: date(2024, 2, 29)
with app.app_context():
    alerts()
    alerts()
assert d.execute("select count(*) from notices").fetchone()[0] == 2
print("Passed")
