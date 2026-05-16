import os
import re
import bcrypt
import pyotp
import qrcode
import io
import base64
from datetime import datetime, timedelta, timezone
from functools import wraps

from flask import (
    Flask, render_template, redirect, url_for,
    request, session, flash, abort, g
)
from flask_sqlalchemy import SQLAlchemy
from flask_wtf.csrf import CSRFProtect
from sqlalchemy import text

BASE_DIR = os.path.abspath(os.path.dirname(__file__))

app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.urandom(32),
    SQLALCHEMY_DATABASE_URI=f"sqlite:///{os.path.join(BASE_DIR, 'users.db')}",
    SQLALCHEMY_TRACK_MODIFICATIONS=False,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
    WTF_CSRF_TIME_LIMIT=3600,
)

db = SQLAlchemy(app)
csrf = CSRFProtect(app)

FAILED_ATTEMPTS: dict[str, list] = {}
MAX_ATTEMPTS = 5
LOCKOUT_WINDOW = 300


class User(db.Model):
    __tablename__ = "users"
    id            = db.Column(db.Integer, primary_key=True)
    username      = db.Column(db.String(32), unique=True, nullable=False)
    email         = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(128), nullable=False)
    totp_secret   = db.Column(db.String(64), nullable=True)
    two_fa_enabled = db.Column(db.Boolean, default=False)
    created_at    = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
    last_login    = db.Column(db.DateTime, nullable=True)

    def set_password(self, plaintext: str):
        self.password_hash = bcrypt.hashpw(
            plaintext.encode(), bcrypt.gensalt(rounds=12)
        ).decode()

    def check_password(self, plaintext: str) -> bool:
        return bcrypt.checkpw(plaintext.encode(), self.password_hash.encode())

    def get_totp_uri(self) -> str:
        return pyotp.totp.TOTP(self.totp_secret).provisioning_uri(
            name=self.email, issuer_name="SecureLogin"
        )

    def verify_totp(self, code: str) -> bool:
        totp = pyotp.TOTP(self.totp_secret)
        return totp.verify(code, valid_window=1)


def validate_username(value: str) -> str | None:
    if not value or len(value) < 3:
        return "Username must be at least 3 characters."
    if len(value) > 32:
        return "Username must be under 32 characters."
    if not re.match(r"^[a-zA-Z0-9_]+$", value):
        return "Username may only contain letters, numbers, and underscores."
    return None


def validate_password(value: str) -> str | None:
    if len(value) < 8:
        return "Password must be at least 8 characters."
    if len(value) > 128:
        return "Password is too long."
    if not re.search(r"[A-Z]", value):
        return "Password must contain at least one uppercase letter."
    if not re.search(r"[0-9]", value):
        return "Password must contain at least one number."
    if not re.search(r"[^a-zA-Z0-9]", value):
        return "Password must contain at least one special character."
    return None


def validate_email_addr(value: str) -> str | None:
    pattern = r"^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$"
    if not value or not re.match(pattern, value):
        return "Enter a valid email address."
    if len(value) > 120:
        return "Email address is too long."
    return None


def is_locked_out(identifier: str) -> bool:
    now = datetime.now(timezone.utc).timestamp()
    attempts = FAILED_ATTEMPTS.get(identifier, [])
    recent = [t for t in attempts if now - t < LOCKOUT_WINDOW]
    FAILED_ATTEMPTS[identifier] = recent
    return len(recent) >= MAX_ATTEMPTS


def record_failure(identifier: str):
    now = datetime.now(timezone.utc).timestamp()
    FAILED_ATTEMPTS.setdefault(identifier, []).append(now)


def clear_failures(identifier: str):
    FAILED_ATTEMPTS.pop(identifier, None)


def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if "user_id" not in session:
            flash("Please log in to access this page.", "warning")
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return decorated


def generate_qr_b64(uri: str) -> str:
    img = qrcode.make(uri)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return base64.b64encode(buf.getvalue()).decode()


@app.route("/")
def index():
    if "user_id" in session:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if "user_id" in session:
        return redirect(url_for("dashboard"))

    errors = {}
    form_data = {}

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email    = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm  = request.form.get("confirm_password", "")
        form_data = {"username": username, "email": email}

        err = validate_username(username)
        if err:
            errors["username"] = err

        err = validate_email_addr(email)
        if err:
            errors["email"] = err

        err = validate_password(password)
        if err:
            errors["password"] = err
        elif password != confirm:
            errors["confirm_password"] = "Passwords do not match."

        if not errors:
            existing = User.query.filter(
                (User.username == username) | (User.email == email)
            ).first()
            if existing:
                if existing.username == username:
                    errors["username"] = "Username already taken."
                else:
                    errors["email"] = "Email already registered."

        if not errors:
            user = User(username=username, email=email)
            user.set_password(password)
            db.session.add(user)
            db.session.commit()
            flash("Account created. Please log in.", "success")
            return redirect(url_for("login"))

    return render_template("register.html", errors=errors, form_data=form_data)


@app.route("/login", methods=["GET", "POST"])
def login():
    if "user_id" in session:
        return redirect(url_for("dashboard"))

    error = None

    if request.method == "POST":
        identifier = request.form.get("username", "").strip()
        password   = request.form.get("password", "")

        if is_locked_out(identifier):
            error = "Too many failed attempts. Try again in 5 minutes."
            return render_template("login.html", error=error)

        user = User.query.filter(
            (User.username == identifier) | (User.email == identifier)
        ).first()

        if not user or not user.check_password(password):
            record_failure(identifier)
            remaining = MAX_ATTEMPTS - len(FAILED_ATTEMPTS.get(identifier, []))
            error = f"Invalid credentials. {max(remaining, 0)} attempt(s) remaining."
        else:
            clear_failures(identifier)
            if user.two_fa_enabled:
                session["pre_2fa_user_id"] = user.id
                return redirect(url_for("verify_2fa"))
            _complete_login(user)
            return redirect(url_for("dashboard"))

    return render_template("login.html", error=error)


def _complete_login(user: User):
    session.clear()
    session.permanent = True
    session["user_id"] = user.id
    session["username"] = user.username
    user.last_login = datetime.now(timezone.utc)
    db.session.commit()


@app.route("/verify-2fa", methods=["GET", "POST"])
def verify_2fa():
    uid = session.get("pre_2fa_user_id")
    if not uid:
        return redirect(url_for("login"))

    error = None
    if request.method == "POST":
        code = request.form.get("code", "").replace(" ", "")
        user = User.query.get(uid)
        if user and user.verify_totp(code):
            _complete_login(user)
            session.pop("pre_2fa_user_id", None)
            return redirect(url_for("dashboard"))
        else:
            error = "Invalid or expired code."

    return render_template("verify_2fa.html", error=error)


@app.route("/dashboard")
@login_required
def dashboard():
    user = User.query.get(session["user_id"])
    if not user:
        return redirect(url_for("logout"))
    return render_template("dashboard.html", user=user)


@app.route("/setup-2fa", methods=["GET", "POST"])
@login_required
def setup_2fa():
    user = User.query.get(session["user_id"])
    if not user:
        return redirect(url_for("logout"))

    if user.two_fa_enabled:
        flash("Two-factor authentication is already enabled.", "info")
        return redirect(url_for("dashboard"))

    if not user.totp_secret:
        user.totp_secret = pyotp.random_base32()
        db.session.commit()

    qr_b64 = generate_qr_b64(user.get_totp_uri())
    error  = None

    if request.method == "POST":
        code = request.form.get("code", "").replace(" ", "")
        if user.verify_totp(code):
            user.two_fa_enabled = True
            db.session.commit()
            flash("Two-factor authentication enabled.", "success")
            return redirect(url_for("dashboard"))
        else:
            error = "Incorrect code. Scan the QR code again and retry."

    return render_template("setup_2fa.html", qr_b64=qr_b64,
                           secret=user.totp_secret, error=error)


@app.route("/disable-2fa", methods=["POST"])
@login_required
def disable_2fa():
    user = User.query.get(session["user_id"])
    if user:
        user.two_fa_enabled = False
        user.totp_secret = None
        db.session.commit()
        flash("Two-factor authentication disabled.", "info")
    return redirect(url_for("dashboard"))


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for("login"))


@app.after_request
def set_security_headers(response):
    response.headers["X-Frame-Options"]        = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-XSS-Protection"]       = "1; mode=block"
    response.headers["Referrer-Policy"]         = "strict-origin-when-cross-origin"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src https://fonts.gstatic.com; img-src 'self' data:;"
    )
    return response


if __name__ == "__main__":
    with app.app_context():
        db.create_all()
    app.run(debug=True, port=5000)
