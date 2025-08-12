# app.py
import os
import base64
import sqlite3
import io

from flask import Flask, g, render_template, request, redirect, url_for, flash, send_file
import rsa
import pyotp
import qrcode
from passlib.hash import bcrypt

# --- Configuration ---
DB = "mfa_rsa.db"
RSA_KEYSIZE = 2048
PUBKEY_FILE = "server_pub.pem"
PRIVKEY_FILE = "server_priv.pem"

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET", "change_this_to_a_random_value")

# --- DB helpers ---
def get_db():
    db = getattr(g, "_db", None)
    if db is None:
        db = g._db = sqlite3.connect(DB, check_same_thread=False)
        db.row_factory = sqlite3.Row
    return db

def init_db():
    db = get_db()
    db.execute("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        totp_secret_encrypted TEXT NOT NULL
    );
    """)
    db.commit()

@app.teardown_appcontext
def close_db(exc):
    db = getattr(g, "_db", None)
    if db is not None:
        db.close()

# --- RSA key management (persisted) ---
def load_or_create_keys():
    if os.path.exists(PUBKEY_FILE) and os.path.exists(PRIVKEY_FILE):
        pub_pem = open(PUBKEY_FILE, "rb").read()
        priv_pem = open(PRIVKEY_FILE, "rb").read()
        pubkey = rsa.PublicKey.load_pkcs1(pub_pem)
        privkey = rsa.PrivateKey.load_pkcs1(priv_pem)
    else:
        pubkey, privkey = rsa.newkeys(RSA_KEYSIZE)
        with open(PUBKEY_FILE, "wb") as f:
            f.write(pubkey.save_pkcs1())
        with open(PRIVKEY_FILE, "wb") as f:
            f.write(privkey.save_pkcs1())
    return pubkey, privkey

pubkey, privkey = load_or_create_keys()

# --- Routes ---
@app.route("/")
def home():
    return redirect(url_for("register"))

@app.route("/register", methods=["GET", "POST"])
def register():
    """
    GET: show registration form
    POST: create user, generate TOTP secret, encrypt with server public key and store.
    Also create and display QR code for scanning.
    """
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if not username or not password:
            flash("Username and password required", "danger")
            return redirect(url_for("register"))

        db = get_db()
        # check exists
        if db.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone():
            flash("Username already exists", "danger")
            return redirect(url_for("register"))

        # generate TOTP secret (plaintext for provisioning QR)
        secret = pyotp.random_base32()

        # encrypt secret with server public key for storage
        encrypted = rsa.encrypt(secret.encode(), pubkey)
        encrypted_b64 = base64.b64encode(encrypted).decode()

        pw_hash = bcrypt.hash(password)
        db.execute("INSERT INTO users (username, password_hash, totp_secret_encrypted) VALUES (?,?,?)",
                   (username, pw_hash, encrypted_b64))
        db.commit()

        # create provisioning URI and QR image to show
        totp = pyotp.TOTP(secret)
        provisioning_uri = totp.provisioning_uri(name=username, issuer_name="MFA-RSA-Demo")

        # generate qr image bytes
        qr_img = qrcode.make(provisioning_uri)
        buf = io.BytesIO()
        qr_img.save(buf, format="PNG")
        buf.seek(0)
        qr_b64 = base64.b64encode(buf.getvalue()).decode()

        flash("Registered successfully. Scan the QR code in your authenticator app.", "success")
        # Render template with QR embedded
        return render_template("register_done.html", qr_b64=qr_b64, username=username)

    # GET
    return render_template("register.html")

@app.route("/login", methods=["GET", "POST"])
def login():
    """
    GET: show login form
    POST: verify username+password -> then show OTP input (same page with a message)
    """
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if not username or not password:
            flash("Username and password required", "danger")
            return redirect(url_for("login"))

        db = get_db()
        row = db.execute("SELECT id, password_hash FROM users WHERE username = ?", (username,)).fetchone()
        if not row or not bcrypt.verify(password, row["password_hash"]):
            flash("Invalid username or password", "danger")
            return redirect(url_for("login"))

        # Password OK: show OTP form and carry username in hidden input
        flash("Password verified — enter your OTP code below.", "info")
        return render_template("login.html", show_otp=True, username=username)

    # GET
    return render_template("login.html", show_otp=False)

@app.route("/verify-otp", methods=["POST"])
def verify_otp():
    """
    Verify OTP:
    - retrieve encrypted secret from DB
    - decrypt with server private key
    - verify OTP using pyotp
    """
    username = request.form.get("username", "").strip()
    otp = request.form.get("otp", "").strip()

    if not username or not otp:
        flash("Username and OTP required", "danger")
        return redirect(url_for("login"))

    db = get_db()
    row = db.execute("SELECT totp_secret_encrypted FROM users WHERE username = ?", (username,)).fetchone()
    if not row:
        flash("User not found", "danger")
        return redirect(url_for("login"))

    try:
        encrypted_b64 = row["totp_secret_encrypted"]
        encrypted = base64.b64decode(encrypted_b64)
        secret = rsa.decrypt(encrypted, privkey).decode()
    except Exception as e:
        app.logger.exception("Failed to decrypt stored TOTP secret")
        flash("Internal error: failed to retrieve TOTP secret", "danger")
        return redirect(url_for("login"))

    totp = pyotp.TOTP(secret)
    if totp.verify(otp, valid_window=1):
        flash("Authentication successful! ✅", "success")
        return render_template("success.html", username=username)
    else:
        flash("Invalid OTP. Try again.", "danger")
        return redirect(url_for("login"))

# small route to let users download the server public key if needed
@app.route("/server_pub.pem")
def download_pub():
    return send_file(PUBKEY_FILE, mimetype="application/x-pem-file", as_attachment=True,
                     download_name="server_pub.pem")

if __name__ == "__main__":
    # ensure DB and keys ready under app context
    with app.app_context():
        init_db()
    app.run(host="0.0.0.0", port=5000, debug=True)
