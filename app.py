#############################
# GRIEVANCE GRABBER - SINGLE FILE PYTHON PROJECT (INLINE T1)
# FULL WORKING APPLICATION - CLEAN + ERROR FREE
#############################

# -------------------------
# IMPORTS
# -------------------------
import os
import sqlite3
import json
import secrets
import hashlib
import binascii
import logging
import datetime
import traceback
import requests
import hmac
import base64

from functools import wraps
from flask import (
    Flask, request, jsonify, redirect,
    url_for, render_template_string, make_response
)

###############################################################
# CONFIGURATION
###############################################################

DATABASE_FILE = "grievance.db"

# Inline templates only (T1)
USE_INLINE_TEMPLATES = True

# JWT CONFIG
ACCESS_TOKEN_EXP_MIN = 20
REFRESH_TOKEN_EXP_DAYS = 5
# derived minutes for refresh token
REFRESH_TOKEN_EXP_MIN = REFRESH_TOKEN_EXP_DAYS * 24 * 60
JWT_SECRET = "super_secret_key_change_me"
JWT_ALGO = "HS256"

APP_TITLE = "Grievance Grabber"

###############################################################
# LOGGING
###############################################################

logging.basicConfig(
    filename="app.log",
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s"
)
logger = logging.getLogger(__name__)

###############################################################
# UTILITY HELPERS
###############################################################

def now():
    return datetime.datetime.utcnow()

def generate_id():
    return secrets.token_hex(16)

def json_response(msg=None, status=200, **extra):
    d = {"message": msg}
    d.update(extra)
    return jsonify(d), status

###############################################################
# PASSWORD HASHING (PBKDF2 - H2)
###############################################################

def hash_password(password: str):
    """Returns (salt_hex, hash_hex)"""
    salt = os.urandom(16)
    pwd_hash = hashlib.pbkdf2_hmac(
        'sha256',
        password.encode(),
        salt,
        100000
    )
    return binascii.hexlify(salt).decode(), binascii.hexlify(pwd_hash).decode()


def verify_password(password: str, salt_hex: str, pwd_hash_hex: str):
    salt = binascii.unhexlify(salt_hex.encode())
    pwd_hash = hashlib.pbkdf2_hmac(
        'sha256',
        password.encode(),
        salt,
        100000
    )
    return binascii.hexlify(pwd_hash).decode() == pwd_hash_hex

###############################################################
# JWT IMPLEMENTATION
###############################################################

def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()

def b64url_decode(data: str) -> bytes:
    padding = "=" * ((4 - len(data) % 4) % 4)
    return base64.urlsafe_b64decode(data + padding)

def create_jwt(payload: dict, exp_minutes=20):
    header = {"alg": JWT_ALGO, "typ": "JWT"}

    payload = dict(payload)
    payload["exp"] = int((now() + datetime.timedelta(minutes=exp_minutes)).timestamp())

    h_b64 = b64url_encode(json.dumps(header).encode())
    p_b64 = b64url_encode(json.dumps(payload).encode())

    signature = hmac.new(
        JWT_SECRET.encode(),
        f"{h_b64}.{p_b64}".encode(),
        hashlib.sha256
    ).digest()

    s_b64 = b64url_encode(signature)

    return f"{h_b64}.{p_b64}.{s_b64}"

def decode_jwt(token: str):
    try:
        h_b64, p_b64, s_b64 = token.split(".")
        payload = json.loads(b64url_decode(p_b64))
        return payload
    except:
        return None

def verify_jwt(token: str):
    try:
        h_b64, p_b64, s_b64 = token.split(".")
    except:
        return None

    expected_sig = hmac.new(
        JWT_SECRET.encode(),
        f"{h_b64}.{p_b64}".encode(),
        hashlib.sha256
    ).digest()

    if b64url_encode(expected_sig) != s_b64:
        return None

    payload = decode_jwt(token)
    if not payload:
        return None

    if "exp" in payload and payload["exp"] < int(now().timestamp()):
        return None

    return payload

###############################################################
# AUTH DECORATOR
###############################################################

def require_auth(role=None):
    def wrapper(func):
        @wraps(func)
        def inner(*args, **kwargs):
            token = request.cookies.get("access_token")
            if not token:
                return redirect(url_for("login"))

            payload = verify_jwt(token)
            if not payload:
                return redirect(url_for("login"))

            # Role check
            if role and payload.get("role") != role:
                return json_response("Forbidden", 403)

            request.user = payload
            return func(*args, **kwargs)
        return inner
    return wrapper

###############################################################
# FLASK APP INITIALIZATION
###############################################################

app = Flask(__name__)
app.secret_key = "session_secret_key_change_me"

###############################################################
# CHUNK 2 — DATABASE LAYER (SQLite)
###############################################################

# -------------------------
# DB CONNECTION
# -------------------------
def get_db():
    conn = sqlite3.connect(DATABASE_FILE)
    conn.row_factory = sqlite3.Row
    return conn

# -------------------------
# DB QUERY HELPERS (return dicts)
# -------------------------
def db_query_one(query, params=()):
    conn = get_db()
    cur = conn.cursor()
    cur.execute(query, params)
    row = cur.fetchone()
    conn.close()
    return dict(row) if row else None

def db_query_all(query, params=()):
    conn = get_db()
    cur = conn.cursor()
    cur.execute(query, params)
    rows = cur.fetchall()
    conn.close()
    return [dict(r) for r in rows]

def db_execute(query, params=()):
    conn = get_db()
    cur = conn.cursor()
    cur.execute(query, params)
    conn.commit()
    conn.close()

def db_insert(query, params=()):
    conn = get_db()
    cur = conn.cursor()
    cur.execute(query, params)
    conn.commit()
    lid = cur.lastrowid
    conn.close()
    return lid

###############################################################
# TABLE CREATION
###############################################################

def init_db():
    conn = get_db()
    cur = conn.cursor()

    # USERS TABLE
    cur.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT,
            email TEXT UNIQUE,
            salt TEXT,
            password_hash TEXT,
            role TEXT DEFAULT 'user'
        )
    """)

    # COMPLAINTS TABLE
    cur.execute("""
        CREATE TABLE IF NOT EXISTS complaints (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            company TEXT,
            product TEXT,
            complaint TEXT,
            date TEXT,
            FOREIGN KEY(user_id) REFERENCES users(id)
        )
    """)

    # BOOKMARKS TABLE
    cur.execute("""
        CREATE TABLE IF NOT EXISTS bookmarks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            complaint_id INTEGER,
            FOREIGN KEY(user_id) REFERENCES users(id),
            FOREIGN KEY(complaint_id) REFERENCES complaints(id)
        )
    """)

    conn.commit()
    conn.close()
    print("Database initialized.")

###############################################################
# USER MODEL FUNCTIONS
###############################################################

def create_user(name, email, password):
    salt, pwd_hash = hash_password(password)
    try:
        return db_insert(
            "INSERT INTO users (name, email, salt, password_hash) VALUES (?, ?, ?, ?)",
            (name, email, salt, pwd_hash)
        )
    except:
        return None

def get_user_by_email(email):
    return db_query_one(
        "SELECT * FROM users WHERE email = ?",
        (email,)
    )

def get_user_by_id(uid):
    return db_query_one(
        "SELECT * FROM users WHERE id = ?",
        (uid,)
    )

def update_user_profile(uid, name, email):
    db_execute(
        "UPDATE users SET name=?, email=? WHERE id=?",
        (name, email, uid)
    )

def update_user_password(uid, new_password):
    salt, pwd_hash = hash_password(new_password)
    db_execute(
        "UPDATE users SET salt=?, password_hash=? WHERE id=?",
        (salt, pwd_hash, uid)
    )

###############################################################
# COMPLAINT MODEL FUNCTIONS
###############################################################

def add_complaint(user_id, company, product, complaint):
    date = now().strftime("%Y-%m-%d")
    return db_insert(
        "INSERT INTO complaints (user_id, company, product, complaint, date) VALUES (?, ?, ?, ?, ?)",
        (user_id, company, product, complaint, date)
    )

def list_complaints_by_user(uid):
    return db_query_all(
        "SELECT * FROM complaints WHERE user_id=? ORDER BY id DESC",
        (uid,)
    )

def list_all_complaints():
    return db_query_all("SELECT * FROM complaints ORDER BY id DESC")

def get_complaint(cid):
    row = db_query_one(
        "SELECT * FROM complaints WHERE id=?",
        (cid,)
    )
    return row

def delete_complaint(cid, uid=None, is_admin=False):
    if is_admin:
        db_execute("DELETE FROM complaints WHERE id=?", (cid,))
    else:
        db_execute("DELETE FROM complaints WHERE id=? AND user_id=?", (cid, uid))

###############################################################
# BOOKMARK MODEL FUNCTIONS
###############################################################

def add_bookmark(uid, cid):
    return db_insert(
        "INSERT INTO bookmarks (user_id, complaint_id) VALUES (?, ?)",
        (uid, cid)
    )

def list_bookmarks(uid):
    return db_query_all("""
        SELECT b.id, c.company, c.product, c.complaint, c.date
        FROM bookmarks b
        JOIN complaints c ON c.id = b.complaint_id
        WHERE b.user_id = ?
        ORDER BY b.id DESC
    """, (uid,))

def delete_bookmark(bid, uid):
    db_execute(
        "DELETE FROM bookmarks WHERE id=? AND user_id=?",
        (bid, uid)
    )

###############################################################
# CHUNK 3 — AUTH ROUTES (REGISTER, LOGIN, LOGOUT)
###############################################################

#############################
# REGISTER
#############################
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if not (name and email and password):
            return render_page(TPL_REGISTER, title="Register", error="All fields required")

        if get_user_by_email(email):
            return render_page(TPL_REGISTER, title="Register", error="Email already exists")

        uid = create_user(name, email, password)
        if not uid:
            return render_page(TPL_REGISTER, title="Register", error="Error creating user")

        return redirect(url_for("login"))

    return render_page(TPL_REGISTER, title="Register")


#############################
# LOGIN
#############################
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        user = get_user_by_email(email)
        if not user:
            return render_page(TPL_LOGIN, title="Login", error="Invalid credentials")

        if not verify_password(password, user["salt"], user["password_hash"]):
            return render_page(TPL_LOGIN, title="Login", error="Invalid credentials")

        # Create Access + Refresh token
        access_token = create_jwt(
            {"user_id": user["id"], "email": user["email"], "role": user.get("role", "user")},
            exp_minutes=ACCESS_TOKEN_EXP_MIN
        )
        refresh_token = create_jwt(
            {"user_id": user["id"], "email": user["email"], "role": user.get("role", "user")},
            exp_minutes=REFRESH_TOKEN_EXP_MIN
        )

        resp = make_response(redirect(url_for("dashboard")))
        resp.set_cookie("access_token", access_token, httponly=True)
        resp.set_cookie("refresh_token", refresh_token, httponly=True)
        return resp

    return render_page(TPL_LOGIN, title="Login")


#############################
# LOGOUT
#############################
@app.route("/logout")
def logout():
    resp = make_response(redirect(url_for("login")))
    resp.delete_cookie("access_token")
    resp.delete_cookie("refresh_token")
    return resp


###############################################################
# TOKEN REFRESH
###############################################################
@app.route("/refresh_token")
def refresh_token():
    token = request.cookies.get("refresh_token")
    payload = verify_jwt(token)

    if not payload:
        return redirect(url_for("login"))

    # issue new access token
    new_access = create_jwt(
        {"user_id": payload["user_id"], "email": payload["email"], "role": payload.get("role", "user")},
        exp_minutes=ACCESS_TOKEN_EXP_MIN
    )

    resp = make_response(redirect(url_for("dashboard")))
    resp.set_cookie("access_token", new_access, httponly=True)
    return resp


###############################################################
# PROFILE + PROFILE UPDATE
###############################################################
@app.route("/profile")
@require_auth()
def profile():
    uid = request.user["user_id"]
    user = get_user_by_id(uid)
    return render_page(TPL_PROFILE, title="Profile", user=user)


@app.route("/profile/update", methods=["POST"])
@require_auth()
def profile_update():
    uid = request.user["user_id"]
    name = request.form.get("name", "")
    email = request.form.get("email", "")
    update_user_profile(uid, name, email)
    return redirect(url_for("profile"))


@app.route("/profile/password", methods=["POST"])
@require_auth()
def profile_password():
    uid = request.user["user_id"]
    pwd = request.form.get("password", "")
    if pwd:
        update_user_password(uid, pwd)
    return redirect(url_for("profile"))

###############################################################
# CHUNK 4 — DASHBOARD + COMPLAINTS MODULE
###############################################################

#############################
# DASHBOARD
#############################
@app.route("/dashboard")
@require_auth()
def dashboard():
    uid = request.user["user_id"]
    rows = list_complaints_by_user(uid)
    return render_page(TPL_DASHBOARD, title="Dashboard", complaints=rows)


#############################
# ADD COMPLAINT
#############################
@app.route("/complaints/add", methods=["GET", "POST"])
@require_auth()
def complaints_add():
    if request.method == "POST":
        company = request.form.get("company", "")
        product = request.form.get("product", "")
        complaint = request.form.get("complaint", "")

        if not (company and product and complaint):
            return render_page(
                TPL_COMPLAINT_ADD,
                title="Add Complaint",
                error="All fields required"
            )

        add_complaint(request.user["user_id"], company, product, complaint)
        return redirect(url_for("dashboard"))

    return render_page(TPL_COMPLAINT_ADD, title="Add Complaint")


#############################
# VIEW SINGLE COMPLAINT
#############################
@app.route("/complaints/<cid>")
@require_auth()
def complaint_detail(cid):
    row = get_complaint(cid)
    if not row:
        return render_page(
            TPL_BASE,
            title="Not Found",
            content="Complaint not found."
        )

    # Permission check
    if row["user_id"] != request.user["user_id"] and request.user["role"] != "admin":
        return render_page(
            TPL_BASE,
            title="Forbidden",
            content="You cannot view this complaint."
        )

    return render_page(TPL_COMPLAINT_DETAIL, title="Complaint Detail", c=row)


#############################
# DELETE COMPLAINT
#############################
@app.route("/complaints/delete/<cid>")
@require_auth()
def complaint_delete(cid):
    row = get_complaint(cid)
    if not row:
        return redirect(url_for("dashboard"))

    uid = request.user["user_id"]
    is_admin = (request.user["role"] == "admin")

    delete_complaint(cid, uid, is_admin)
    return redirect(url_for("dashboard"))

###############################################################
# CHUNK 5 — BOOKMARKS MODULE
###############################################################

#############################
# ADD BOOKMARK
#############################
@app.route("/bookmarks/add/<cid>")
@require_auth()
def bookmarks_add(cid):
    user_id = request.user["user_id"]
    row = get_complaint(cid)

    if not row:
        return render_page(TPL_BASE, title="Error", content="Complaint not found.")

    # Only admin or owner can bookmark
    if row["user_id"] != user_id and request.user["role"] != "admin":
        return render_page(TPL_BASE, title="Forbidden", content="Not allowed.")

    # Check duplicates
    existing = db_query_one(
        "SELECT * FROM bookmarks WHERE user_id=? AND complaint_id=?",
        (user_id, cid)
    )
    if existing:
        return redirect(url_for("bookmarks_list"))

    add_bookmark(user_id, cid)
    return redirect(url_for("bookmarks_list"))


#############################
# LIST BOOKMARKS
#############################
@app.route("/bookmarks")
@require_auth()
def bookmarks_list():
    uid = request.user["user_id"]
    rows = list_bookmarks(uid)
    return render_page(TPL_BOOKMARKS, title="My Bookmarks", bookmarks=rows)


#############################
# DELETE BOOKMARK
#############################
@app.route("/bookmarks/delete/<bid>")
@require_auth()
def bookmarks_delete(bid):
    uid = request.user["user_id"]
    delete_bookmark(bid, uid)
    return redirect(url_for("bookmarks_list"))

###############################################################
# CHUNK 5 — EXTERNAL API FETCH MODULE
###############################################################

# API used:
# https://jsonplaceholder.typicode.com/comments

@app.route("/external")
@require_auth()
def external_fetch():
    try:
        res = requests.get("https://jsonplaceholder.typicode.com/comments", timeout=5)
        if res.status_code != 200:
            return render_page(
                TPL_BASE,
                title="External API Error",
                content="API returned an error."
            )
        data = res.json()
    except Exception as e:
        return render_page(
            TPL_BASE,
            title="External API Error",
            content=f"Failed to fetch data: {e}"
        )

    # Optional search
    q = request.args.get("q", "").lower()
    if q:
        data = [d for d in data if q in d.get("name", "").lower() or q in d.get("body", "").lower()]

    return render_page(
        TPL_EXTERNAL,
        title="External Complaints",
        data=data,
        q=q
    )

###############################################################
# CHUNK 6 — ADMIN MODULE
###############################################################

#############################
# ADMIN DASHBOARD
#############################
@app.route("/admin")
@require_auth(role="admin")
def admin_dashboard():
    users = db_query_all("SELECT id, name, email, role FROM users ORDER BY id DESC")
    complaints = list_all_complaints()
    return render_page(
        TPL_ADMIN,
        title="Admin Dashboard",
        users=users,
        complaints=complaints
    )


#############################
# ADMIN DELETE ANY COMPLAINT
#############################
@app.route("/admin/complaints/delete/<cid>")
@require_auth(role="admin")
def admin_complaint_delete(cid):
    delete_complaint(cid, is_admin=True)
    return redirect(url_for("admin_dashboard"))

###############################################################
# CHUNK 6.5 — INLINE HTML TEMPLATES (T1)
###############################################################

# ------------------------
# BASE TEMPLATE
# ------------------------
TPL_BASE = """
<!DOCTYPE html>
<html>
<head>
<title>{{ title }}</title>
<style>
body { font-family: Arial; background:#f8f8f8; margin:0; padding:0; }
.nav { background:#333; padding:10px; color:white; }
.nav a { color:white; margin-right:15px; text-decoration:none; }
.container { padding:20px; }
.card { background:white; padding:15px; border-radius:8px; box-shadow:0 0 5px #aaa; margin-bottom:20px; }
input, textarea, select { width:100%;padding:8px;margin-top:8px;margin-bottom:10px; }
button { padding:8px 18px; background:#333; color:white; border:none; cursor:pointer; }
.error { color:red; margin-bottom:10px; }
</style>
</head>
<body>

<div class="nav">
  <a href="/dashboard">Dashboard</a>
  <a href="/complaints/add">Add Complaint</a>
  <a href="/bookmarks">Bookmarks</a>
  <a href="/external">External API</a>
  <a href="/profile">Profile</a>
  {% if request.user and request.user.role == 'admin' %}
    <a href="/admin">Admin</a>
  {% endif %}
  <a href="/logout">Logout</a>
</div>

<div class="container">
  {{ content|safe }}
  {% block body %}{% endblock %}
</div>

</body>
</html>
"""

# ------------------------
# LOGIN
# ------------------------
TPL_LOGIN = """
{% block body %}
<div class="card">
  <h2>Login</h2>
  {% if error %}<div class="error">{{ error }}</div>{% endif %}
  <form method="POST">
    <input name="email" placeholder="Email" />
    <input type="password" name="password" placeholder="Password" />
    <button>Login</button>
  </form>
  <p><a href="/register">Create account</a></p>
</div>
{% endblock %}
"""

# ------------------------
# REGISTER
# ------------------------
TPL_REGISTER = """
{% block body %}
<div class="card">
  <h2>Register</h2>
  {% if error %}<div class="error">{{ error }}</div>{% endif %}
  <form method="POST">
    <input name="name" placeholder="Name" />
    <input name="email" placeholder="Email" />
    <input type="password" name="password" placeholder="Password" />
    <button>Register</button>
  </form>
  <p><a href="/login">Already have an account?</a></p>
</div>
{% endblock %}
"""

# ------------------------
# DASHBOARD
# ------------------------
TPL_DASHBOARD = """
{% block body %}
<h2>Your Complaints</h2>
{% if complaints %}
  {% for c in complaints %}
  <div class="card">
    <strong>{{ c.company }}</strong> — {{ c.product }} <br>
    {{ c.complaint }} <br>
    <small>{{ c.date }}</small><br><br>
    <a href="/complaints/{{ c.id }}">View</a> |
    <a href="/complaints/delete/{{ c.id }}">Delete</a> |
    <a href="/bookmarks/add/{{ c.id }}">Bookmark</a>
  </div>
  {% endfor %}
{% else %}
  <p>No complaints yet.</p>
{% endif %}
{% endblock %}
"""

# ------------------------
# ADD COMPLAINT
# ------------------------
TPL_COMPLAINT_ADD = """
{% block body %}
<div class="card">
  <h2>Add Complaint</h2>
  {% if error %}<div class="error">{{ error }}</div>{% endif %}
  <form method="POST">
    <input name="company" placeholder="Company" />
    <input name="product" placeholder="Product" />
    <textarea name="complaint" placeholder="Complaint"></textarea>
    <button>Submit</button>
  </form>
</div>
{% endblock %}
"""

# ------------------------
# COMPLAINT DETAIL
# ------------------------
TPL_COMPLAINT_DETAIL = """
{% block body %}
<div class="card">
  <h2>{{ c.company }} — {{ c.product }}</h2>
  <p>{{ c.complaint }}</p>
  <small>{{ c.date }}</small><br><br>
  <a href="/bookmarks/add/{{ c.id }}">Bookmark</a>
</div>
{% endblock %}
"""

# ------------------------
# BOOKMARKS
# ------------------------
TPL_BOOKMARKS = """
{% block body %}
<h2>My Bookmarks</h2>
{% if bookmarks %}
  {% for b in bookmarks %}
  <div class="card">
    <strong>{{ b.company }}</strong> — {{ b.product }} <br>
    {{ b.complaint }} <br>
    <small>{{ b.date }}</small><br><br>
    <a href="/bookmarks/delete/{{ b.id }}">Remove</a>
  </div>
  {% endfor %}
{% else %}
  <p>No bookmarks yet.</p>
{% endif %}
{% endblock %}
"""

# ------------------------
# EXTERNAL API PAGE
# ------------------------
TPL_EXTERNAL = """
{% block body %}
<h2>External Complaints (Dummy API)</h2>

<form method="GET">
  <input name="q" placeholder="Search..." value="{{ q }}" />
  <button>Search</button>
</form>
<br>

{% for d in data %}
<div class="card">
  <strong>{{ d.name }}</strong> (User {{ d.email }})<br><br>
  {{ d.body }}
</div>
{% endfor %}

{% endblock %}
"""

# ------------------------
# PROFILE PAGE
# ------------------------
TPL_PROFILE = """
{% block body %}
<div class="card">
<h2>Profile</h2>
<form method="POST" action="/profile/update">
  <input name="name" value="{{ user.name }}" />
  <input name="email" value="{{ user.email }}" />
  <button>Update Profile</button>
</form>

<h3>Update Password</h3>
<form method="POST" action="/profile/password">
  <input type="password" name="password" placeholder="New Password" />
  <button>Update Password</button>
</form>
</div>
{% endblock %}
"""

# ------------------------
# ADMIN DASHBOARD
# ------------------------
TPL_ADMIN = """
{% block body %}
<h2>Admin Dashboard</h2>

<h3>Users</h3>
{% if users %}
  {% for u in users %}
  <div class="card">
    ID: {{ u.id }} <br>
    Name: {{ u.name }} <br>
    Email: {{ u.email }} <br>
    Role: {{ u.role }}
  </div>
  {% endfor %}
{% else %}
  <p>No users found.</p>
{% endif %}

<h3>All Complaints</h3>
{% if complaints %}
  {% for c in complaints %}
  <div class="card">
    [{{ c.id }}] {{ c.company }} — {{ c.product }}<br>
    {{ c.complaint }}<br>
    <small>{{ c.date }}</small><br><br>
    <a href="/admin/complaints/delete/{{ c.id }}">Delete</a>
  </div>
  {% endfor %}
{% else %}
  <p>No complaints found.</p>
{% endif %}
{% endblock %}
"""

# =============================
# INLINE TEMPLATE RENDER WRAPPER
# =============================
def render_page(body_tpl, **context):
    """
    Renders a body template (body_tpl) into HTML, then injects it into TPL_BASE
    via the {{ content|safe }} placeholder.
    """
    # First render the main page body HTML
    body_html = render_template_string(body_tpl, **context)

    # Then inject it into the base layout
    return render_template_string(TPL_BASE, content=body_html, **context)

###############################################################
# CHUNK 7 — BEFORE REQUEST, ERROR HANDLERS, APP START
###############################################################

from flask import g

###############################################################
# BEFORE REQUEST — LOAD USER FOR TEMPLATES
###############################################################
@app.before_request
def load_user():
    token = request.cookies.get("access_token")
    payload = verify_jwt(token) if token else None

    if payload:
        # fetch full user details for templates
        user_row = get_user_by_id(payload["user_id"])
        request.user = {
            "user_id": payload["user_id"],
            "email": payload["email"],
            "role": payload.get("role", "user"),
            "name": user_row["name"] if user_row else ""
        }
    else:
        request.user = None


###############################################################
# ERROR HANDLERS
###############################################################
@app.errorhandler(404)
def error_404(e):
    return render_page(
        TPL_BASE,
        title="Not Found",
        content="Page not found."
    ), 404


@app.errorhandler(500)
def error_500(e):
    logger.error("500 Error: " + str(e) + "\n" + traceback.format_exc())
    return render_page(
        TPL_BASE,
        title="Server Error",
        content="An internal server error occurred."
    ), 500


###############################################################
# ROOT REDIRECT
###############################################################
@app.route("/")
def index():
    return redirect(url_for("login"))


###############################################################
# MAIN ENTRY POINT
###############################################################
if __name__ == "__main__":
    print("Initializing database...")
    init_db()
    print("Grievance Grabber is running on http://127.0.0.1:5000")
    app.run(debug=True)
