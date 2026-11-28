import logging
import os
import re
import sqlite3
from functools import wraps
from flask import Flask, render_template, request, redirect, session, flash, abort
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "MySecretKeyIsSOPrettyButSecret")

# ---------- Security logging (Part 4) ----------
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
sec_log = logging.getLogger("security")
sec_log.setLevel(logging.INFO)
if not sec_log.handlers:
    _h = logging.FileHandler(os.path.join(BASE_DIR, "security.log"), encoding="utf-8")
    _h.setFormatter(logging.Formatter("%(asctime)s | %(message)s", "%Y-%m-%d %H:%M:%S"))
    sec_log.addHandler(_h)


def log_event(event, user=None, note_id=None):
    """Writes: timestamp | event type | user (name or id) | note id.
    Passwords and note content are never passed to this function."""
    user = "anonymous" if user is None else str(user)
    user = re.sub(r"[^A-Za-z0-9_ ]", "", user)[:40]   # stop log injection
    sec_log.info("event=%s | user=%s | note_id=%s",
                 event, user or "unknown", "-" if note_id is None else note_id)


def login_required(view):
    """Only logged-in users can reach notes pages; others go to /login."""
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            log_event("UNAUTHENTICATED_ACCESS")
            return redirect("/login")
        return view(*args, **kwargs)
    return wrapped


def get_owned_note(note_id, action):
    """Server-side ownership check for every view and delete request.
    404 if the note does not exist, 403 (and a log entry) if it is someone else's."""
    db = get_db()
    note = db.execute("SELECT * FROM notes WHERE note_id = ?", (note_id,)).fetchone()
    db.close()
    if note is None:
        abort(404)
    if note["user_id"] != session["user_id"]:
        log_event("ACCESS_DENIED_" + action, session["user_id"], note_id)
        abort(403)
    return note


@app.errorhandler(403)
def forbidden(_):
    return render_template("error.html", code=403,
                           message="Access denied: this note belongs to another user."), 403


@app.errorhandler(404)
def not_found(_):
    return render_template("error.html", code=404, message="Note not found."), 404

USERNAME_MIN, USERNAME_MAX = 3, 30
PASSWORD_MIN, PASSWORD_MAX = 8, 128
TITLE_MAX, CONTENT_MAX = 100, 2000

def check_account(name, pw):
    if not name or not pw:
        return "Username and password are required"
    if not (USERNAME_MIN <= len(name) <= USERNAME_MAX):
        return f"Username must be {USERNAME_MIN}-{USERNAME_MAX} characters"
    if not re.fullmatch(r"[A-Za-z0-9_]+", name):
        return "Username can only use letters, numbers and _"
    if not (PASSWORD_MIN <= len(pw) <= PASSWORD_MAX):
        return f"Password must be {PASSWORD_MIN}-{PASSWORD_MAX} characters"
    return None

def check_note(title, content):
    if not title or not content:
        return "Title and content are required"
    if len(title) > TITLE_MAX:
        return f"Title must be at most {TITLE_MAX} characters"
    if len(content) > CONTENT_MAX:
        return f"Content must be at most {CONTENT_MAX} characters"
    return None


def get_db(): 
    conn = sqlite3.connect("notes.db")
    conn.row_factory = sqlite3.Row
    return conn


def init_db():   
    conn = get_db()
    conn.execute("""
        CREATE TABLE IF NOT EXISTS users (
            user_id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS notes (
            note_id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            title TEXT NOT NULL,
            content TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users(user_id)
        )
    """)
    conn.commit()
    conn.close()

@app.route("/")
def home():
    return render_template("home.html")

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name = request.form.get("username", "").strip()
        pw = request.form.get("password", "")
        error = check_account(name, pw)
        if error:
            flash(error)
            return redirect("/register")
        hashed = generate_password_hash(pw)

        db = get_db()
        try:
            db.execute(
                "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                (name, hashed),
            )
            db.commit()
        except sqlite3.IntegrityError:
            db.close()
            flash("That username is already taken")
            return redirect("/register")

        db.close()
        log_event("REGISTER", name)
        flash("Account created, please log in")
        return redirect("/login")

    return render_template("register.html")
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        name = request.form.get("username", "").strip()
        pw = request.form.get("password", "")
        if not name or not pw:
            flash("Username and password are required")
            return redirect("/login")

        db = get_db()
        user = db.execute(
            "SELECT * FROM users WHERE username = ?", (name,)
        ).fetchone()
        db.close()

        if user and check_password_hash(user["password_hash"], pw):
            session.clear()
            session["user_id"] = user["user_id"]
            log_event("LOGIN_SUCCESS", user["user_id"])
            return redirect("/notes")

        log_event("LOGIN_FAILED", name)
        flash("Wrong username or password")
        return redirect("/login")

    return render_template("login.html")


@app.route("/logout")
def logout():
    if "user_id" in session:
        log_event("LOGOUT", session["user_id"])
    session.clear()
    return redirect("/login")

@app.route("/notes")
@login_required
def notes():
    db = get_db()
    rows = db.execute(
        "SELECT * FROM notes WHERE user_id = ?", (session["user_id"],)
    ).fetchall()
    db.close()

    return render_template("notes.html", notes=rows)


@app.route("/add", methods=["GET", "POST"])
@login_required
def add_note():
    if request.method == "POST":
        title = request.form.get("title", "").strip()
        content = request.form.get("content", "").strip()
        error = check_note(title, content)
        if error:
            flash(error)
            return redirect("/add")

        db = get_db()
        cur = db.execute(
            "INSERT INTO notes (user_id, title, content) VALUES (?, ?, ?)",
            (session["user_id"], title, content),
        )
        db.commit()
        new_id = cur.lastrowid
        db.close()
        log_event("NOTE_CREATED", session["user_id"], new_id)

        flash("Note saved")
        return redirect("/notes")

    return render_template("add_note.html")


@app.route("/note/<int:note_id>")
@login_required
def view_note(note_id):
    note = get_owned_note(note_id, "VIEW")
    return render_template("view_note.html", note=note)


@app.route("/delete/<int:note_id>", methods=["POST"])
@login_required
def delete_note(note_id):
    get_owned_note(note_id, "DELETE")          # ownership check before deleting
    db = get_db()
    db.execute(
        "DELETE FROM notes WHERE note_id = ? AND user_id = ?",
        (note_id, session["user_id"]),
    )
    db.commit()
    db.close()
    log_event("NOTE_DELETED", session["user_id"], note_id)

    flash("Note deleted")
    return redirect("/notes")

if __name__ == "__main__":
    init_db()
    app.run(port=5000, debug=False)