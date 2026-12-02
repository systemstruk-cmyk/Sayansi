"""Sayansi Learn: a dynamic Flask site backed by SQLite.

Run locally:     python app.py   then open http://127.0.0.1:5000
Run production:  gunicorn -w 2 -b 0.0.0.0:8000 app:app
"""
import json
import os
import re
import sqlite3
import uuid
from datetime import datetime, timezone
from functools import wraps

from flask import Flask, g, jsonify, render_template, request, send_from_directory, session
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("SAYANSI_DB", os.path.join(BASE_DIR, "sayansi.db"))
UPLOAD_DIR = os.environ.get("SAYANSI_UPLOADS", os.path.join(BASE_DIR, "uploads"))
SECRET_FILE = os.path.join(BASE_DIR, "secret.key")

SUBJECTS = ["Physics", "Biology", "Chemistry", "Mathematics"]
ROLES = ("learner", "teacher")
EMAIL_RE = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")
URL_RE = re.compile(r"^https?://\S+$")
# field name -> (label, allowed extensions)
UPLOAD_FIELDS = {
    "video_file": ("video", {"mp4", "webm", "mov", "ogv"}),
    "audio_file": ("audio", {"mp3", "wav", "ogg", "m4a"}),
    "doc_file": ("document", {"pdf", "doc", "docx", "ppt", "pptx", "xls", "xlsx", "txt", "png", "jpg", "jpeg"}),
}


def env_flag(name, default=False):
    val = os.environ.get(name)
    if val is None:
        return default
    return val.strip().lower() in {"1", "true", "yes", "on"}


os.makedirs(os.path.dirname(os.path.abspath(DB_PATH)), exist_ok=True)
os.makedirs(UPLOAD_DIR, exist_ok=True)


def load_secret():
    """Use SAYANSI_SECRET if set, otherwise create a secret once and reuse it."""
    env_value = os.environ.get("SAYANSI_SECRET")
    if env_value:
        return env_value
    if not os.path.exists(SECRET_FILE):
        with open(SECRET_FILE, "w", encoding="utf-8") as fh:
            fh.write(uuid.uuid4().hex + uuid.uuid4().hex)
    with open(SECRET_FILE, encoding="utf-8") as fh:
        return fh.read().strip()


app = Flask(
    __name__,
    template_folder=os.path.join(BASE_DIR, "templates"),
    static_folder=os.path.join(BASE_DIR, "static"),
)
app.config.update(
    SECRET_KEY=load_secret(),
    MAX_CONTENT_LENGTH=200 * 1024 * 1024,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=env_flag("SAYANSI_COOKIE_SECURE", False),
)

if env_flag("SAYANSI_TRUST_PROXY", False):
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('learner', 'teacher')),
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS lessons (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    teacher_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    title TEXT NOT NULL,
    subject TEXT NOT NULL,
    body TEXT NOT NULL DEFAULT '',
    video_url TEXT NOT NULL DEFAULT '',
    video_file TEXT NOT NULL DEFAULT '',
    audio_url TEXT NOT NULL DEFAULT '',
    audio_file TEXT NOT NULL DEFAULT '',
    doc_file TEXT NOT NULL DEFAULT '',
    doc_name TEXT NOT NULL DEFAULT '',
    question TEXT NOT NULL DEFAULT '',
    options TEXT NOT NULL DEFAULT '[]',
    correct INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS attempts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    lesson_id INTEGER NOT NULL REFERENCES lessons(id) ON DELETE CASCADE,
    choice INTEGER NOT NULL,
    correct INTEGER NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS completions (
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    lesson_id INTEGER NOT NULL REFERENCES lessons(id) ON DELETE CASCADE,
    created_at TEXT NOT NULL,
    PRIMARY KEY (user_id, lesson_id)
);
"""


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    con = sqlite3.connect(DB_PATH)
    con.executescript(SCHEMA)
    con.commit()
    con.close()


def scalar(sql, params=()):
    return get_db().execute(sql, params).fetchone()[0]


class ApiError(Exception):
    def __init__(self, message, status=400):
        super().__init__(message)
        self.message = message
        self.status = status


@app.errorhandler(ApiError)
def handle_api_error(err):
    return jsonify(error=err.message), err.status


@app.errorhandler(413)
def handle_too_large(_err):
    return jsonify(error="That file is too large. The limit is 200 MB."), 413


@app.errorhandler(404)
def handle_not_found(_err):
    if request.path.startswith("/api/"):
        return jsonify(error="Not found."), 404
    return render_template("index.html"), 404


def current_user():
    if "user_id" not in session:
        return None
    if "current" not in g:
        g.current = get_db().execute(
            "SELECT id, name, email, role FROM users WHERE id = ?", (session["user_id"],)
        ).fetchone()
    return g.current


def require(role=None):
    """Require a signed-in user (optionally of a given role). The user is passed as the first argument."""
    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            user = current_user()
            if user is None:
                raise ApiError("Please sign in first.", 401)
            if role and user["role"] != role:
                raise ApiError("Only " + role + " accounts can do that.", 403)
            return fn(user, *args, **kwargs)
        return wrapper
    return decorator


def public_user(row):
    return {"id": row["id"], "name": row["name"], "email": row["email"], "role": row["role"]}


def clean_text(value, label, max_len, required=True):
    if value is None:
        value = ""
    if not isinstance(value, str):
        raise ApiError(label + " is not valid.")
    value = value.strip()
    if required and not value:
        raise ApiError(label + " is required.")
    if len(value) > max_len:
        raise ApiError(label + " must be " + str(max_len) + " characters or fewer.")
    return value


def clean_url(value, label):
    value = clean_text(value, label, 2000, required=False)
    if value and not URL_RE.match(value):
        raise ApiError(label + " must start with http:// or https://.")
    return value


# ---------- Pages ----------

@app.get("/")
def index():
    return render_template("index.html")


# ---------- Accounts ----------

@app.post("/api/signup")
def signup():
    data = request.get_json(silent=True) or {}
    name = clean_text(data.get("name"), "Full name", 100)
    if len(name) < 2:
        raise ApiError("Full name must be at least 2 characters.")
    email = clean_text(data.get("email"), "Email", 254).lower()
    if not EMAIL_RE.match(email):
        raise ApiError("Enter a valid email address.")
    password = data.get("password")
    if not isinstance(password, str) or not (6 <= len(password) <= 200):
        raise ApiError("Password must be 6 to 200 characters.")
    role = data.get("role") or "learner"
    if role not in ROLES:
        raise ApiError("Choose learner or teacher.")
    db = get_db()
    if db.execute("SELECT 1 FROM users WHERE email = ?", (email,)).fetchone():
        raise ApiError("An account with this email already exists.", 409)
    cur = db.execute(
        "INSERT INTO users (name, email, password_hash, role, created_at) VALUES (?, ?, ?, ?, ?)",
        (name, email, generate_password_hash(password), role, now()),
    )
    db.commit()
    session.clear()
    session["user_id"] = cur.lastrowid
    row = db.execute("SELECT id, name, email, role FROM users WHERE id = ?", (cur.lastrowid,)).fetchone()
    return jsonify(user=public_user(row)), 201


@app.post("/api/login")
def login():
    data = request.get_json(silent=True) or {}
    email = data.get("email") if isinstance(data.get("email"), str) else ""
    password = data.get("password") if isinstance(data.get("password"), str) else ""
    row = get_db().execute("SELECT * FROM users WHERE email = ?", (email.strip().lower(),)).fetchone()
    if row is None or not check_password_hash(row["password_hash"], password):
        raise ApiError("Email or password is incorrect.", 401)
    session.clear()
    session["user_id"] = row["id"]
    return jsonify(user=public_user(row))


@app.post("/api/logout")
def logout():
    session.clear()
    return jsonify(ok=True)


@app.get("/api/me")
def me():
    user = current_user()
    return jsonify(user=public_user(user) if user else None)


# ---------- Lessons ----------

def media_url(url, file_name):
    if url:
        return url
    return "/uploads/" + file_name if file_name else ""


def lesson_out(row, uid):
    """Public view of a lesson. The correct answer is never included."""
    return {
        "id": row["id"],
        "title": row["title"],
        "subject": row["subject"],
        "body": row["body"],
        "video": media_url(row["video_url"], row["video_file"]),
        "audio": media_url(row["audio_url"], row["audio_file"]),
        "doc": "/uploads/" + row["doc_file"] if row["doc_file"] else "",
        "docName": row["doc_name"],
        "question": row["question"],
        "options": json.loads(row["options"]),
        "teacher": row["teacher_name"],
        "mine": row["teacher_id"] == uid,
        "done": bool(row["done"]),
        "created": row["created_at"],
    }


LESSON_SELECT = """
SELECT l.*, u.name AS teacher_name,
       EXISTS(SELECT 1 FROM completions c WHERE c.lesson_id = l.id AND c.user_id = ?) AS done
FROM lessons l JOIN users u ON u.id = l.teacher_id
"""


@app.get("/api/lessons")
@require()
def list_lessons(user):
    rows = get_db().execute(LESSON_SELECT + " ORDER BY l.id DESC", (user["id"],)).fetchall()
    return jsonify(lessons=[lesson_out(r, user["id"]) for r in rows])


@app.post("/api/lessons")
@require("teacher")
def create_lesson(user):
    form = request.form
    title = clean_text(form.get("title"), "Lesson title", 120)
    subject = form.get("subject", "")
    if subject not in SUBJECTS:
        raise ApiError("Choose a subject from the list.")
    body = clean_text(form.get("body"), "Written notes", 20000, required=False)
    video_url = clean_url(form.get("video_url"), "Video link")
    audio_url = clean_url(form.get("audio_url"), "Audio link")

    # Validate uploads before saving anything.
    uploads = {}
    for field, (label, exts) in UPLOAD_FIELDS.items():
        f = request.files.get(field)
        if f and f.filename:
            ext = f.filename.rsplit(".", 1)[-1].lower() if "." in f.filename else ""
            if ext not in exts:
                raise ApiError("That " + label + " file type is not supported (." + (ext or "none") + ").")
            uploads[field] = (f, ext)

    if not (body or video_url or audio_url or uploads):
        raise ApiError("Add some material: written notes, a video, audio, or a file.")

    question = clean_text(form.get("question"), "Question", 300, required=False)
    options, correct = [], 0
    if question:
        options = [o.strip() for o in (form.get("options") or "").splitlines() if o.strip()]
        if not 2 <= len(options) <= 6:
            raise ApiError("Add 2 to 6 answer options, one per line.")
        if any(len(o) > 200 for o in options):
            raise ApiError("Each answer option must be 200 characters or fewer.")
        try:
            correct = int(form.get("correct", "0"))
        except ValueError:
            raise ApiError("Choose the correct answer.")
        if not 0 <= correct < len(options):
            raise ApiError("Choose the correct answer.")

    saved = {"video_file": "", "audio_file": "", "doc_file": ""}
    doc_name = ""
    for field, (f, ext) in uploads.items():
        stored = uuid.uuid4().hex + "." + ext
        f.save(os.path.join(UPLOAD_DIR, stored))
        saved[field] = stored
        if field == "doc_file":
            doc_name = secure_filename(f.filename) or stored

    db = get_db()
    cur = db.execute(
        """INSERT INTO lessons (teacher_id, title, subject, body, video_url, video_file, audio_url,
               audio_file, doc_file, doc_name, question, options, correct, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (user["id"], title, subject, body, video_url, saved["video_file"], audio_url,
         saved["audio_file"], saved["doc_file"], doc_name, question, json.dumps(options), correct, now()),
    )
    db.commit()
    row = db.execute(LESSON_SELECT + " WHERE l.id = ?", (user["id"], cur.lastrowid)).fetchone()
    return jsonify(lesson=lesson_out(row, user["id"])), 201


@app.delete("/api/lessons/<int:lesson_id>")
@require("teacher")
def delete_lesson(user, lesson_id):
    db = get_db()
    row = db.execute("SELECT * FROM lessons WHERE id = ?", (lesson_id,)).fetchone()
    if row is None:
        raise ApiError("Lesson not found.", 404)
    if row["teacher_id"] != user["id"]:
        raise ApiError("You can only remove lessons you published.", 403)
    db.execute("DELETE FROM lessons WHERE id = ?", (lesson_id,))
    db.commit()
    for col in ("video_file", "audio_file", "doc_file"):
        if row[col]:
            try:
                os.remove(os.path.join(UPLOAD_DIR, row[col]))
            except OSError:
                pass
    return jsonify(ok=True)


@app.post("/api/lessons/<int:lesson_id>/answer")
@require("learner")
def answer(user, lesson_id):
    db = get_db()
    row = db.execute("SELECT question, options, correct FROM lessons WHERE id = ?", (lesson_id,)).fetchone()
    if row is None:
        raise ApiError("Lesson not found.", 404)
    if not row["question"]:
        raise ApiError("This lesson has no question.")
    data = request.get_json(silent=True) or {}
    try:
        choice = int(data.get("choice"))
    except (TypeError, ValueError):
        raise ApiError("Choose an answer first.")
    if not 0 <= choice < len(json.loads(row["options"])):
        raise ApiError("Choose an answer first.")
    correct = int(choice == row["correct"])
    db.execute(
        "INSERT INTO attempts (user_id, lesson_id, choice, correct, created_at) VALUES (?, ?, ?, ?, ?)",
        (user["id"], lesson_id, choice, correct, now()),
    )
    db.commit()
    return jsonify(correct=bool(correct), answer=row["correct"])


@app.post("/api/lessons/<int:lesson_id>/complete")
@require("learner")
def complete(user, lesson_id):
    db = get_db()
    if db.execute("SELECT 1 FROM lessons WHERE id = ?", (lesson_id,)).fetchone() is None:
        raise ApiError("Lesson not found.", 404)
    db.execute(
        "INSERT OR IGNORE INTO completions (user_id, lesson_id, created_at) VALUES (?, ?, ?)",
        (user["id"], lesson_id, now()),
    )
    db.commit()
    return jsonify(ok=True)


@app.get("/api/stats")
@require()
def stats(user):
    uid = user["id"]
    if user["role"] == "teacher":
        return jsonify(stats={
            "lessons": scalar("SELECT COUNT(*) FROM lessons WHERE teacher_id = ?", (uid,)),
            "learners": scalar(
                """SELECT COUNT(DISTINCT user_id) FROM (
                       SELECT a.user_id FROM attempts a JOIN lessons l ON l.id = a.lesson_id WHERE l.teacher_id = ?
                       UNION
                       SELECT c.user_id FROM completions c JOIN lessons l ON l.id = c.lesson_id WHERE l.teacher_id = ?
                   )""",
                (uid, uid),
            ),
            "completions": scalar(
                "SELECT COUNT(*) FROM completions c JOIN lessons l ON l.id = c.lesson_id WHERE l.teacher_id = ?",
                (uid,),
            ),
            "avg_score": scalar(
                "SELECT AVG(a.correct) * 100 FROM attempts a JOIN lessons l ON l.id = a.lesson_id WHERE l.teacher_id = ?",
                (uid,),
            ),
        })
    return jsonify(stats={
        "lessons": scalar("SELECT COUNT(*) FROM lessons"),
        "completed": scalar("SELECT COUNT(*) FROM completions WHERE user_id = ?", (uid,)),
        "attempts": scalar("SELECT COUNT(*) FROM attempts WHERE user_id = ?", (uid,)),
        "avg_score": scalar("SELECT AVG(correct) * 100 FROM attempts WHERE user_id = ?", (uid,)),
    })


# ---------- Uploaded media (signed-in users only) ----------

@app.get("/uploads/<path:name>")
@require()
def uploads(_user, name):
    return send_from_directory(UPLOAD_DIR, name)


init_db()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", "5000")), debug=False)
