import random
import time
import os
import sqlite3
from flask import Flask, render_template, request, redirect, session, send_file
from werkzeug.security import generate_password_hash, check_password_hash
from flask_mail import Mail, Message

app = Flask(__name__)
app.secret_key = "secret123"

UPLOAD_FOLDER = "uploads"

# ================= SQLITE DATABASE =================
conn = sqlite3.connect("database.db", check_same_thread=False)
cursor = conn.cursor()

# CREATE TABLES (auto create if not exist)
cursor.execute("""
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT,
    email TEXT,
    password TEXT
)
""")

cursor.execute("""
CREATE TABLE IF NOT EXISTS files (
    file_id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER,
    file_name TEXT,
    file_path TEXT,
    file_password TEXT
)
""")

conn.commit()

# ================= EMAIL CONFIG =================
app.config['MAIL_SERVER'] = 'smtp.gmail.com'
app.config['MAIL_PORT'] = 587
app.config['MAIL_USE_TLS'] = True
app.config['MAIL_USERNAME'] = 'afsheenumyma@gmail.com'
app.config['MAIL_PASSWORD'] = 'gjwf oyid hlnt aotv'

mail = Mail(app)

# ================= HOME =================
@app.route("/")
def home():
    return render_template("login.html")

# ================= REGISTER =================
@app.route("/register")
def register_page():
    return render_template("register.html")

@app.route("/register_user", methods=["POST"])
def register_user():
    username = request.form["username"]
    email = request.form["email"]
    password = request.form["password"]

    otp = random.randint(100000, 999999)

    session["otp"] = str(otp)
    session["temp_user"] = {
        "username": username,
        "email": email,
        "password": password
    }

    msg = Message("Your OTP Code",
                  sender=app.config['MAIL_USERNAME'],
                  recipients=[email])
    msg.body = f"Your OTP is: {otp}"
    mail.send(msg)

    return redirect("/verify_otp_page")

# ================= OTP =================
@app.route("/verify_otp_page")
def verify_otp_page():
    return render_template("otp.html")

@app.route("/verify_otp", methods=["POST"])
def verify_otp():
    if request.form["otp"] == session.get("otp"):

        data = session.get("temp_user")
        hashed = generate_password_hash(data["password"])

        cursor.execute(
            "INSERT INTO users (username,email,password) VALUES (?,?,?)",
            (data["username"], data["email"], hashed)
        )
        conn.commit()

        session.pop("otp", None)
        session.pop("temp_user", None)

        return redirect("/")

    return "Invalid OTP"

# ================= LOGIN =================
@app.route("/login", methods=["POST"])
def login():

    username = request.form["username"]
    password = request.form["password"]

    if "attempts" not in session:
        session["attempts"] = 0

    if "lock_time" in session:
        if time.time() < session["lock_time"]:
            return "Account locked. Try later ⛔"
        else:
            session["attempts"] = 0
            session.pop("lock_time")

    cursor.execute("SELECT * FROM users WHERE username=?", (username,))
    user = cursor.fetchone()

    if user and check_password_hash(user[3], password):
        session["user_id"] = user[0]
        session["attempts"] = 0
        return redirect("/dashboard")

    else:
        session["attempts"] += 1

        if session["attempts"] >= 3:
            session["lock_time"] = time.time() + 120

            # 🚨 EMAIL ALERT
            cursor.execute("SELECT email FROM users WHERE username=?", (username,))
            result = cursor.fetchone()

            if result:
                msg = Message("⚠️ Security Alert",
                              sender=app.config['MAIL_USERNAME'],
                              recipients=[result[0]])
                msg.body = "Multiple failed login attempts detected. Account locked."
                mail.send(msg)

            return "Too many attempts. Locked for 2 mins 🚨"

        return f"Invalid login ({3 - session['attempts']} attempts left)"

# ================= DASHBOARD =================
@app.route("/dashboard")
def dashboard():

    if "user_id" not in session:
        return redirect("/")

    cursor.execute("SELECT * FROM files WHERE user_id=?", (session["user_id"],))
    files = cursor.fetchall()

    total_size = 0
    for f in files:
        if os.path.exists(f[3]):
            total_size += os.path.getsize(f[3])

    total_mb = round(total_size / (1024 * 1024), 2)

    return render_template("dashboard.html", files=files, total_mb=total_mb)

# ================= FILES =================
@app.route("/files")
def files_page():

    if "user_id" not in session:
        return redirect("/")

    cursor.execute("SELECT * FROM files WHERE user_id=?", (session["user_id"],))
    files = cursor.fetchall()

    return render_template("files.html", files=files)

# ================= UPLOAD =================
@app.route("/upload_page")
def upload_page():
    return render_template("upload.html")

@app.route("/upload", methods=["POST"])
def upload():

    if "user_id" not in session:
        return redirect("/")

    file = request.files["file"]
    file_password = request.form["file_password"]

    if file.filename == "":
        return "No file"

    if not os.path.exists(UPLOAD_FOLDER):
        os.makedirs(UPLOAD_FOLDER)

    path = os.path.join(UPLOAD_FOLDER, file.filename)
    file.save(path)

    hashed_pass = generate_password_hash(file_password)

    cursor.execute(
        "INSERT INTO files (user_id,file_name,file_path,file_password) VALUES (?,?,?,?)",
        (session["user_id"], file.filename, path, hashed_pass)
    )
    conn.commit()

    return redirect("/dashboard")

# ================= DOWNLOAD =================
@app.route("/download/<int:file_id>")
def download(file_id):

    if "user_id" not in session:
        return redirect("/")

    return render_template("file_password.html", file_id=file_id)

# ================= VERIFY FILE PASSWORD =================
@app.route("/verify_file_password/<int:file_id>", methods=["POST"])
def verify_file_password(file_id):

    password = request.form["password"]

    cursor.execute(
        "SELECT file_name,file_path,file_password FROM files WHERE file_id=? AND user_id=?",
        (file_id, session["user_id"])
    )
    file = cursor.fetchone()

    if file and check_password_hash(file[2], password):
        return send_file(file[1], as_attachment=True, download_name=file[0])
    else:
        return "Wrong password ❌"

# ================= DELETE =================
@app.route("/delete/<int:file_id>")
def delete(file_id):

    cursor.execute(
        "SELECT file_path FROM files WHERE file_id=? AND user_id=?",
        (file_id, session["user_id"])
    )
    file = cursor.fetchone()

    if file:
        if os.path.exists(file[0]):
            os.remove(file[0])

        cursor.execute(
            "DELETE FROM files WHERE file_id=? AND user_id=?",
            (file_id, session["user_id"])
        )
        conn.commit()

    return redirect("/dashboard")

# ================= LOGOUT =================
@app.route("/logout")
def logout():
    session.clear()
    return redirect("/")

# ================= RUN =================
if __name__ == "__main__":
    app.run(host="0.0.0.0", port=10000)