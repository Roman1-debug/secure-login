# Secure Login System

A Flask web app with bcrypt password hashing, CSRF protection, session management, brute-force rate limiting, and TOTP-based 2FA.

## Setup

```bash
pip install flask flask-sqlalchemy flask-login flask-wtf bcrypt pyotp "qrcode[pil]" email-validator
```

## Run

```bash
python app.py
```

Then open `http://localhost:5000` in your browser.

## Security Features

| Feature | Implementation |
|---|---|
| Password hashing | bcrypt with cost factor 12 |
| SQL injection protection | SQLAlchemy ORM (parameterized queries) |
| CSRF protection | Flask-WTF tokens on all POST forms |
| Session security | HttpOnly + SameSite Lax cookies, 30-min timeout |
| Brute-force protection | 5-attempt lockout for 5 minutes |
| Input validation | Server-side regex on username, email, password |
| 2FA | TOTP via pyotp (Google Authenticator / Authy compatible) |
| Security headers | X-Frame-Options, CSP, X-Content-Type-Options, etc. |
| Password strength | Live client-side strength meter + rule checklist |

## Project Structure

```
secure-login/
├── app.py              # Flask app, models, routes, validation
├── static/
│   └── style.css       # Dark theme UI
├── templates/
│   ├── base.html
│   ├── login.html
│   ├── register.html
│   ├── dashboard.html
│   ├── setup_2fa.html
│   └── verify_2fa.html
└── users.db            # SQLite database (auto-created on first run)
```

## Password Requirements

- Minimum 8 characters
- At least one uppercase letter
- At least one number
- At least one special character
