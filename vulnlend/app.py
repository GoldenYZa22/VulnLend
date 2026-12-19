"""VulnLend: a deliberately vulnerable loan application for security training.

WARNING: this application is insecure ON PURPOSE. Run it only on your own
computer, never on a shared network or the internet, and never reuse any of
its code in a real system.
"""

from __future__ import annotations

import base64
import email
import email.policy
import html
import json
import mimetypes
import os
import random
import sqlite3
import threading
import traceback
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from .data import create_database, md5

SECRET_KEY = "vulnlend-dev-secret-do-not-use"
MAX_LOAN = 500_000


class State:
    def __init__(self, data_dir: Path):
        self.data_dir = data_dir
        self.db_path = data_dir / "vulnlend.db"
        self.upload_dir = data_dir / "uploads"
        self.upload_dir.mkdir(parents=True, exist_ok=True)
        create_database(self.db_path)
        self.lock = threading.Lock()
        self.pending_otp: dict[int, str] = {}

    def db(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn


STYLE = """
body{font-family:system-ui,Segoe UI,Arial,sans-serif;margin:0;background:#f5f7f6;color:#1d2430}
header{background:#0b6e4f;color:#fff;padding:14px 24px;display:flex;gap:24px;align-items:center}
header a{color:#fff;text-decoration:none;font-weight:600}
.warn{background:#fff3cd;border-bottom:1px solid #e0c36a;padding:8px 24px;font-size:14px}
main{max-width:860px;margin:24px auto;padding:0 20px}
.card{background:#fff;border:1px solid #dfe5e2;border-radius:10px;padding:20px;margin-bottom:18px}
input,select{padding:8px;border:1px solid #c4ccc8;border-radius:6px;margin:4px 0 12px;width:100%;box-sizing:border-box}
button{background:#0b6e4f;color:#fff;border:0;padding:10px 18px;border-radius:6px;cursor:pointer}
table{border-collapse:collapse;width:100%}td,th{border-bottom:1px solid #e6ebe8;padding:8px;text-align:left}
.muted{color:#5b6472;font-size:14px}
"""


def page(title: str, body: str, user=None) -> str:
    nav = '<a href="/">VulnLend</a><a href="/help">Help</a>'
    if user:
        nav += '<a href="/dashboard">Dashboard</a><a href="/apply">Apply</a><a href="/profile">Profile</a><a href="/logout">Log out</a>'
    else:
        nav += '<a href="/login">Log in</a>'
    return f"""<!doctype html><html><head><meta charset="utf-8"><title>{html.escape(title)} · VulnLend</title>
<style>{STYLE}</style></head><body><header>{nav}</header>
<div class="warn">Training app. Deliberately insecure. All people and data are fictional. Test only your own local copy.</div>
<main>{body}</main></body></html>"""


class Handler(BaseHTTPRequestHandler):
    server_version = "VulnLend/0.1 Python"
    state: State

    # ---- helpers -------------------------------------------------------
    def log_message(self, fmt, *args):  # keep the console readable
        print("  " + fmt % args)

    def send_html(self, body: str, status: int = 200, headers: dict | None = None):
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def send_json(self, obj, status: int = 200):
        data = json.dumps(obj, indent=2).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def redirect(self, location: str, headers: dict | None = None):
        self.send_response(302)
        self.send_header("Location", location)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()

    def current_user(self):
        jar = cookies.SimpleCookie(self.headers.get("Cookie", ""))
        if "session" not in jar:
            return None
        try:
            decoded = base64.b64decode(jar["session"].value).decode()
            prefix, user_id = decoded.split(":")
            if prefix != "user":
                return None
        except Exception:
            return None
        with self.state.db() as db:
            return db.execute("SELECT * FROM users WHERE id = ?", (int(user_id),)).fetchone()

    def form(self) -> dict[str, str]:
        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length).decode(errors="replace")
        return {k: v[0] for k, v in parse_qs(raw).items()}

    # ---- routing -------------------------------------------------------
    def do_GET(self):
        self.dispatch("GET")

    def do_POST(self):
        self.dispatch("POST")

    def dispatch(self, method: str):
        url = urlparse(self.path)
        query = {k: v[0] for k, v in parse_qs(url.query).items()}
        routes = {
            ("GET", "/"): self.home,
            ("GET", "/login"): self.login_form,
            ("POST", "/login"): self.login,
            ("GET", "/otp"): self.otp_form,
            ("POST", "/otp"): self.otp,
            ("GET", "/logout"): self.logout,
            ("GET", "/dashboard"): self.dashboard,
            ("GET", "/loan"): self.loan,
            ("GET", "/apply"): self.apply_form,
            ("POST", "/apply"): self.apply,
            ("GET", "/profile"): self.profile,
            ("GET", "/profile/bank"): self.change_bank,
            ("POST", "/profile/upload"): self.upload,
            ("GET", "/help"): self.help,
            ("GET", "/api/customers"): self.api_customers,
            ("GET", "/admin"): self.admin,
            ("GET", "/debug"): self.debug,
        }
        try:
            if url.path.startswith("/uploads/") and method == "GET":
                return self.serve_upload(url.path[len("/uploads/"):])
            handler = routes.get((method, url.path))
            if handler is None:
                return self.send_html(page("Not found", "<h1>Page not found</h1>", self.current_user()), 404)
            handler(query)
        except Exception:
            # Verbose errors: the full traceback goes to the browser.
            self.send_html(f"<h1>Internal error</h1><pre>{html.escape(traceback.format_exc())}</pre>", 500)

    # ---- pages ---------------------------------------------------------
    def home(self, q):
        user = self.current_user()
        body = """<div class="card"><h1>Quick loans for life's moments</h1>
<p>Apply in minutes. Get funds the same day.</p><p><a href="/apply">Apply now</a></p></div>"""
        self.send_html(page("Home", body, user))

    def login_form(self, q, error=""):
        err = f'<p style="color:#b00020">{html.escape(error)}</p>' if error else ""
        body = f"""<div class="card"><h1>Log in</h1>{err}<form method="post" action="/login">
<label>Username<input name="username"></label><label>Password<input name="password" type="password"></label>
<button>Log in</button></form></div>"""
        self.send_html(page("Log in", body))

    def login(self, q):
        f = self.form()
        username, password = f.get("username", ""), f.get("password", "")
        sql = f"SELECT * FROM users WHERE username = '{username}' AND password_md5 = '{md5(password)}'"
        with self.state.db() as db:
            row = db.execute(sql).fetchone()
        if not row:
            return self.login_form(q, f"Unknown user or wrong password for '{username}'.")
        otp = f"{random.randint(0, 9999):04d}"
        self.state.pending_otp[row["id"]] = otp
        print(f"\n  [SMS gateway simulation] OTP for {row['username']}: {otp}\n")
        self.redirect(f"/otp?uid={row['id']}")

    def otp_form(self, q, error=""):
        uid = html.escape(q.get("uid", ""))
        err = f'<p style="color:#b00020">{html.escape(error)}</p>' if error else ""
        body = f"""<div class="card"><h1>Enter the 4-digit code</h1>{err}
<p class="muted">We sent a code to your registered phone. (In this training app it is printed in the server console.)</p>
<form method="post" action="/otp?uid={uid}"><input name="code" maxlength="4"><button>Verify</button></form></div>"""
        self.send_html(page("Verify", body))

    def otp(self, q):
        uid = int(q.get("uid", "0"))
        code = self.form().get("code", "")
        if self.state.pending_otp.get(uid) != code:
            return self.otp_form(q, "Incorrect code. Try again.")
        self.state.pending_otp.pop(uid, None)
        token = base64.b64encode(f"user:{uid}".encode()).decode()
        self.redirect("/dashboard", {"Set-Cookie": f"session={token}; Path=/"})

    def logout(self, q):
        self.redirect("/", {"Set-Cookie": "session=; Path=/; Max-Age=0"})

    def require_user(self):
        user = self.current_user()
        if not user:
            self.redirect("/login")
        return user

    def dashboard(self, q):
        user = self.require_user()
        if not user:
            return
        with self.state.db() as db:
            loans = db.execute("SELECT * FROM loans WHERE user_id = ?", (user["id"],)).fetchall()
        rows = "".join(
            f'<tr><td><a href="/loan?id={l["id"]}">#{l["id"]}</a></td><td>NGN {l["amount"]:,}</td>'
            f'<td>{l["interest_rate"]}%</td><td>{html.escape(l["status"])}</td></tr>' for l in loans)
        body = f"""<div class="card"><h1>Welcome, {html.escape(user['full_name'])}</h1>
<table><tr><th>Loan</th><th>Amount</th><th>Rate</th><th>Status</th></tr>{rows or '<tr><td colspan=4>No loans yet</td></tr>'}</table></div>"""
        self.send_html(page("Dashboard", body, user))

    def loan(self, q):
        user = self.require_user()
        if not user:
            return
        with self.state.db() as db:
            row = db.execute(
                "SELECT loans.*, users.full_name, users.phone, users.bvn, users.bank_account FROM loans "
                "JOIN users ON users.id = loans.user_id WHERE loans.id = ?", (int(q.get("id", "0")),)).fetchone()
        if not row:
            return self.send_html(page("Loan", "<h1>Loan not found</h1>", user), 404)
        body = f"""<div class="card"><h1>Loan #{row['id']}</h1><table>
<tr><th>Borrower</th><td>{html.escape(row['full_name'])}</td></tr>
<tr><th>Phone</th><td>{row['phone']}</td></tr><tr><th>BVN</th><td>{row['bvn']}</td></tr>
<tr><th>Payout account</th><td>{row['bank_account']}</td></tr>
<tr><th>Amount</th><td>NGN {row['amount']:,}</td></tr><tr><th>Rate</th><td>{row['interest_rate']}%</td></tr>
<tr><th>Term</th><td>{row['term_months']} months</td></tr><tr><th>Status</th><td>{html.escape(row['status'])}</td></tr>
<tr><th>Purpose</th><td>{html.escape(row['purpose'])}</td></tr></table></div>"""
        self.send_html(page(f"Loan {row['id']}", body, user))

    def apply_form(self, q):
        user = self.require_user()
        if not user:
            return
        body = f"""<div class="card"><h1>Apply for a loan</h1><form method="post" action="/apply">
<label>Amount (NGN, max {MAX_LOAN:,})<input name="amount" type="number" min="10000" max="{MAX_LOAN}" required></label>
<label>Term<select name="term_months"><option>3</option><option>6</option><option>12</option></select></label>
<label>Purpose<input name="purpose" maxlength="80"></label>
<input type="hidden" name="interest_rate" value="24">
<button>Submit application</button></form></div>"""
        self.send_html(page("Apply", body, user))

    def apply(self, q):
        user = self.require_user()
        if not user:
            return
        f = self.form()
        with self.state.lock, self.state.db() as db:
            cur = db.execute(
                "INSERT INTO loans (user_id, amount, interest_rate, term_months, status, purpose) VALUES (?,?,?,?,?,?)",
                (user["id"], int(f.get("amount", "0")), float(f.get("interest_rate", "24")),
                 int(f.get("term_months", "3")), f.get("status", "pending"), f.get("purpose", "")))
            loan_id = cur.lastrowid
        self.redirect(f"/loan?id={loan_id}")

    def profile(self, q):
        user = self.require_user()
        if not user:
            return
        with self.state.db() as db:
            docs = db.execute("SELECT * FROM documents WHERE user_id = ?", (user["id"],)).fetchall()
        doc_list = "".join(f'<li><a href="/uploads/{html.escape(d["filename"])}">{html.escape(d["filename"])}</a></li>'
                           for d in docs) or "<li class='muted'>None yet</li>"
        body = f"""<div class="card"><h1>Profile</h1><p>{html.escape(user['full_name'])} · {user['phone']}</p>
<h3>Payout bank account</h3><p>Current: {user['bank_account']}</p>
<form method="get" action="/profile/bank"><input name="account" placeholder="New 10-digit account number">
<button>Update account</button></form></div>
<div class="card"><h3>Identity documents</h3><ul>{doc_list}</ul>
<form method="post" action="/profile/upload" enctype="multipart/form-data">
<input type="file" name="document"><button>Upload</button></form>
<p class="muted">Upload a photo of your ID card (JPG or PNG).</p></div>"""
        self.send_html(page("Profile", body, user))

    def change_bank(self, q):
        user = self.require_user()
        if not user:
            return
        account = q.get("account", "").strip()
        with self.state.lock, self.state.db() as db:
            db.execute("UPDATE users SET bank_account = ? WHERE id = ?", (account, user["id"]))
        self.redirect("/profile")

    def upload(self, q):
        user = self.require_user()
        if not user:
            return
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length)
        msg = email.message_from_bytes(
            f"Content-Type: {self.headers.get('Content-Type', '')}\r\n\r\n".encode() + body,
            policy=email.policy.default)
        saved = None
        for part in msg.iter_parts():
            filename = part.get_filename()
            if filename:
                safe_name = os.path.basename(filename.replace("\\", "/")) or "upload.bin"
                (self.state.upload_dir / safe_name).write_bytes(part.get_payload(decode=True) or b"")
                saved = safe_name
        if saved:
            with self.state.lock, self.state.db() as db:
                db.execute("INSERT INTO documents (user_id, filename) VALUES (?, ?)", (user["id"], saved))
        self.redirect("/profile")

    def serve_upload(self, name: str):
        path = (self.state.upload_dir / os.path.basename(name))
        if not path.is_file():
            return self.send_html(page("Not found", "<h1>File not found</h1>"), 404)
        data = path.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", mimetypes.guess_type(path.name)[0] or "application/octet-stream")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def help(self, q):
        term = q.get("q", "")
        with self.state.db() as db:
            rows = db.execute("SELECT * FROM help WHERE title LIKE ? OR body LIKE ?",
                              (f"%{term}%", f"%{term}%")).fetchall()
        results = "".join(f"<li><b>{html.escape(r['title'])}</b><br>{html.escape(r['body'])}</li>" for r in rows)
        heading = f"<p>Results for <b>{term}</b></p>" if term else ""
        body = f"""<div class="card"><h1>Help centre</h1><form method="get" action="/help">
<input name="q" placeholder="Search help articles"><button>Search</button></form>{heading}<ul>{results}</ul></div>"""
        self.send_html(page("Help", body, self.current_user()))

    def api_customers(self, q):
        with self.state.db() as db:
            rows = db.execute("SELECT id, username, full_name, phone, bvn, bank_account FROM users").fetchall()
        self.send_json([dict(r) for r in rows])

    def admin(self, q):
        user = self.require_user()
        if not user:
            return
        if user["role"] != "admin":
            return self.send_html(page("Admin", "<h1>Admins only</h1>", user), 403)
        with self.state.db() as db:
            loans = db.execute("SELECT loans.*, users.username FROM loans JOIN users ON users.id = loans.user_id").fetchall()
        rows = "".join(f"<tr><td>#{l['id']}</td><td>{html.escape(l['username'])}</td><td>NGN {l['amount']:,}</td>"
                       f"<td>{l['interest_rate']}%</td><td>{html.escape(l['status'])}</td></tr>" for l in loans)
        body = f"<div class='card'><h1>Admin: all loans</h1><table><tr><th>Loan</th><th>User</th><th>Amount</th><th>Rate</th><th>Status</th></tr>{rows}</table></div>"
        self.send_html(page("Admin", body, user))

    def debug(self, q):
        self.send_json({
            "app": "VulnLend", "debug": True, "secret_key": SECRET_KEY,
            "database": str(self.state.db_path), "upload_dir": str(self.state.upload_dir),
            "default_admin_user": "admin",
        })


def make_server(host: str, port: int, data_dir: Path) -> ThreadingHTTPServer:
    Handler.state = State(data_dir)
    return ThreadingHTTPServer((host, port), Handler)
