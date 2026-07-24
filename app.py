# -*- coding: utf-8 -*-
import os
import re
import secrets
import sqlite3
import hmac
from datetime import datetime
from functools import wraps

from flask import (Flask, g, session, request, redirect, url_for,
                   render_template, flash, abort, send_from_directory)
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "market.db")
UPLOAD_DIR = os.path.join(BASE_DIR, "static", "uploads")
ALLOWED_EXT = {"png", "jpg", "jpeg", "gif", "webp"}
MAGIC = {
    b"\x89PNG\r\n\x1a\n": "png",
    b"\xff\xd8\xff": "jpg",
    b"GIF87a": "gif",
    b"GIF89a": "gif",
    b"RIFF": "webp",
}

app = Flask(__name__)
# SECRET_KEY 는 환경변수에서 읽고, 없으면 실행 중 임의 생성(레포에 비밀 하드코딩 금지)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.config["MAX_CONTENT_LENGTH"] = 3 * 1024 * 1024  # 업로드 3MB 제한
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,      # JS 에서 세션 쿠키 접근 차단(XSS 완화)
    SESSION_COOKIE_SAMESITE="Lax",     # CSRF 완화
)


# ---------------------------------------------------------------- DB
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    os.makedirs(UPLOAD_DIR, exist_ok=True)
    db = sqlite3.connect(DB_PATH)
    db.executescript("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        is_admin INTEGER NOT NULL DEFAULT 0,
        is_blocked INTEGER NOT NULL DEFAULT 0,
        balance INTEGER NOT NULL DEFAULT 100000,
        created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS items (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        seller_id INTEGER NOT NULL REFERENCES users(id),
        title TEXT NOT NULL,
        description TEXT NOT NULL,
        price INTEGER NOT NULL,
        image TEXT,
        is_blocked INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS comments (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        item_id INTEGER NOT NULL REFERENCES items(id),
        user_id INTEGER NOT NULL REFERENCES users(id),
        content TEXT NOT NULL,
        created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS transfers (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        sender_id INTEGER NOT NULL REFERENCES users(id),
        receiver_id INTEGER NOT NULL REFERENCES users(id),
        amount INTEGER NOT NULL,
        created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS reports (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        reporter_id INTEGER NOT NULL REFERENCES users(id),
        target_type TEXT NOT NULL,
        target_id INTEGER NOT NULL,
        reason TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'open',
        created_at TEXT NOT NULL
    );
    """)
    # 최초 관리자 계정 시드 (비밀번호는 환경변수, 없으면 임의 생성 후 콘솔 출력)
    cur = db.execute("SELECT 1 FROM users WHERE username = 'admin'")
    if cur.fetchone() is None:
        admin_pw = os.environ.get("ADMIN_PASSWORD")
        generated = False
        if not admin_pw:
            admin_pw = secrets.token_urlsafe(12)
            generated = True
        db.execute(
            "INSERT INTO users (username, password_hash, is_admin, balance, created_at) VALUES (?,?,?,?,?)",
            ("admin", generate_password_hash(admin_pw), 1, 1000000, now()),
        )
        if generated:
            print("=" * 60)
            print("  [초기 관리자] username: admin   password: %s" % admin_pw)
            print("  (ADMIN_PASSWORD 환경변수로 지정 가능)")
            print("=" * 60)
    db.commit()
    db.close()


def now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


# ---------------------------------------------------------------- auth helpers
def current_user():
    uid = session.get("uid")
    if uid is None:
        return None
    row = get_db().execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
    return row


@app.context_processor
def inject_globals():
    return {"me": current_user(), "csrf_token": get_csrf_token}


def login_required(f):
    @wraps(f)
    def wrap(*a, **k):
        if current_user() is None:
            flash("로그인이 필요합니다.")
            return redirect(url_for("login", next=request.path))
        return f(*a, **k)
    return wrap


def admin_required(f):
    @wraps(f)
    def wrap(*a, **k):
        u = current_user()
        if u is None or not u["is_admin"]:
            abort(403)
        return f(*a, **k)
    return wrap


# ---------------------------------------------------------------- CSRF
def get_csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return session["csrf"]


@app.before_request
def csrf_protect():
    if request.method == "POST":
        token = session.get("csrf", "")
        form_token = request.form.get("csrf_token", "")
        if not token or not hmac.compare_digest(token, form_token):
            abort(400, "CSRF 토큰이 유효하지 않습니다.")


# ---------------------------------------------------------------- validation
USERNAME_RE = re.compile(r"^[A-Za-z0-9_]{3,20}$")


def valid_image(file_storage):
    """확장자 화이트리스트 + 매직바이트 검사로 이미지 위장 업로드 차단."""
    fn = file_storage.filename or ""
    if "." not in fn:
        return None
    ext = fn.rsplit(".", 1)[1].lower()
    if ext not in ALLOWED_EXT:
        return None
    head = file_storage.stream.read(16)
    file_storage.stream.seek(0)
    if not any(head.startswith(sig) for sig in MAGIC):
        return None
    return ext


# ---------------------------------------------------------------- routes: auth
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""
        if not USERNAME_RE.match(username):
            flash("아이디는 영문/숫자/밑줄 3~20자여야 합니다.")
            return render_template("register.html")
        if len(password) < 8:
            flash("비밀번호는 8자 이상이어야 합니다.")
            return render_template("register.html")
        db = get_db()
        exists = db.execute("SELECT 1 FROM users WHERE username = ?", (username,)).fetchone()
        if exists:
            flash("이미 존재하는 아이디입니다.")
            return render_template("register.html")
        db.execute(
            "INSERT INTO users (username, password_hash, created_at) VALUES (?,?,?)",
            (username, generate_password_hash(password), now()),
        )
        db.commit()
        flash("가입 완료. 로그인해주세요.")
        return redirect(url_for("login"))
    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""
        db = get_db()
        user = db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        # 사용자 존재 여부를 노출하지 않도록 동일한 실패 메시지 사용
        if user is None or not check_password_hash(user["password_hash"], password):
            flash("아이디 또는 비밀번호가 올바르지 않습니다.")
            return render_template("login.html")
        if user["is_blocked"]:
            flash("차단된 계정입니다. 관리자에게 문의하세요.")
            return render_template("login.html")
        session.clear()                      # 세션 고정 공격 방지: 로그인 시 세션 재발급
        session["uid"] = user["id"]
        get_csrf_token()
        nxt = request.args.get("next", "")
        if nxt.startswith("/"):              # 오픈 리다이렉트 방지: 내부 경로만 허용
            return redirect(nxt)
        return redirect(url_for("index"))
    return render_template("login.html")


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("index"))


# ---------------------------------------------------------------- routes: items
@app.route("/")
def index():
    db = get_db()
    items = db.execute(
        "SELECT i.*, u.username AS seller FROM items i JOIN users u ON u.id = i.seller_id "
        "WHERE i.is_blocked = 0 ORDER BY i.id DESC"
    ).fetchall()
    return render_template("index.html", items=items, q="")


@app.route("/search")
def search():
    q = (request.args.get("q") or "").strip()
    db = get_db()
    # 파라미터 바인딩으로 SQL 인젝션 차단 (LIKE 와일드카드도 바인딩 값에 포함)
    items = db.execute(
        "SELECT i.*, u.username AS seller FROM items i JOIN users u ON u.id = i.seller_id "
        "WHERE i.is_blocked = 0 AND (i.title LIKE ? OR i.description LIKE ?) ORDER BY i.id DESC",
        (f"%{q}%", f"%{q}%"),
    ).fetchall()
    return render_template("index.html", items=items, q=q)


@app.route("/items/new", methods=["GET", "POST"])
@login_required
def item_new():
    if request.method == "POST":
        title = (request.form.get("title") or "").strip()
        description = (request.form.get("description") or "").strip()
        price_raw = (request.form.get("price") or "").strip()
        if not (1 <= len(title) <= 100) or not (1 <= len(description) <= 2000):
            flash("제목(1~100자)/설명(1~2000자)을 확인하세요.")
            return render_template("item_new.html")
        if not price_raw.isdigit() or not (0 <= int(price_raw) <= 100_000_000):
            flash("가격은 0 이상의 정수여야 합니다.")
            return render_template("item_new.html")
        price = int(price_raw)

        image_name = None
        file = request.files.get("image")
        if file and file.filename:
            ext = valid_image(file)
            if not ext:
                flash("이미지는 png/jpg/gif/webp 만, 위조 파일은 차단됩니다.")
                return render_template("item_new.html")
            image_name = f"{secrets.token_hex(16)}.{ext}"   # 임의 파일명: 경로조작/덮어쓰기 방지
            file.save(os.path.join(UPLOAD_DIR, secure_filename(image_name)))

        db = get_db()
        db.execute(
            "INSERT INTO items (seller_id, title, description, price, image, created_at) VALUES (?,?,?,?,?,?)",
            (current_user()["id"], title, description, price, image_name, now()),
        )
        db.commit()
        flash("상품이 등록되었습니다.")
        return redirect(url_for("index"))
    return render_template("item_new.html")


@app.route("/items/<int:item_id>")
def item_detail(item_id):
    db = get_db()
    item = db.execute(
        "SELECT i.*, u.username AS seller FROM items i JOIN users u ON u.id = i.seller_id WHERE i.id = ?",
        (item_id,),
    ).fetchone()
    if item is None:
        abort(404)
    me = current_user()
    if item["is_blocked"] and not (me and me["is_admin"]):
        abort(404)
    comments = db.execute(
        "SELECT c.*, u.username AS author FROM comments c JOIN users u ON u.id = c.user_id "
        "WHERE c.item_id = ? ORDER BY c.id ASC",
        (item_id,),
    ).fetchall()
    return render_template("item_detail.html", item=item, comments=comments)


@app.route("/items/<int:item_id>/comment", methods=["POST"])
@login_required
def add_comment(item_id):
    content = (request.form.get("content") or "").strip()
    db = get_db()
    item = db.execute("SELECT id, is_blocked FROM items WHERE id = ?", (item_id,)).fetchone()
    if item is None or item["is_blocked"]:
        abort(404)
    if not (1 <= len(content) <= 500):
        flash("댓글은 1~500자여야 합니다.")
        return redirect(url_for("item_detail", item_id=item_id))
    db.execute(
        "INSERT INTO comments (item_id, user_id, content, created_at) VALUES (?,?,?,?)",
        (item_id, current_user()["id"], content, now()),
    )
    db.commit()
    return redirect(url_for("item_detail", item_id=item_id))


@app.route("/items/<int:item_id>/delete", methods=["POST"])
@login_required
def item_delete(item_id):
    db = get_db()
    item = db.execute("SELECT * FROM items WHERE id = ?", (item_id,)).fetchone()
    if item is None:
        abort(404)
    me = current_user()
    # 소유자 또는 관리자만 삭제 가능 (IDOR/권한상승 방지)
    if item["seller_id"] != me["id"] and not me["is_admin"]:
        abort(403)
    db.execute("DELETE FROM comments WHERE item_id = ?", (item_id,))
    db.execute("DELETE FROM items WHERE id = ?", (item_id,))
    db.commit()
    flash("삭제되었습니다.")
    return redirect(url_for("index"))


@app.route("/report", methods=["POST"])
@login_required
def report():
    target_type = request.form.get("target_type", "")
    target_id = request.form.get("target_id", "")
    reason = (request.form.get("reason") or "").strip()[:500]
    if target_type not in ("item", "user") or not target_id.isdigit() or not reason:
        abort(400)
    db = get_db()
    db.execute(
        "INSERT INTO reports (reporter_id, target_type, target_id, reason, created_at) VALUES (?,?,?,?,?)",
        (current_user()["id"], target_type, int(target_id), reason, now()),
    )
    db.commit()
    flash("신고가 접수되었습니다.")
    return redirect(request.referrer or url_for("index"))


# ---------------------------------------------------------------- routes: wallet / transfer
@app.route("/wallet", methods=["GET", "POST"])
@login_required
def wallet():
    db = get_db()
    me = current_user()
    if request.method == "POST":
        to_name = (request.form.get("to") or "").strip()
        amount_raw = (request.form.get("amount") or "").strip()
        if not amount_raw.isdigit() or int(amount_raw) <= 0:
            flash("송금액은 1 이상의 정수여야 합니다.")
            return redirect(url_for("wallet"))
        amount = int(amount_raw)
        receiver = db.execute("SELECT * FROM users WHERE username = ?", (to_name,)).fetchone()
        if receiver is None:
            flash("받는 사람을 찾을 수 없습니다.")
            return redirect(url_for("wallet"))
        if receiver["id"] == me["id"]:
            flash("자기 자신에게는 송금할 수 없습니다.")
            return redirect(url_for("wallet"))
        # 단일 트랜잭션 + 잔액 재확인(원자성) → 이중지불/음수잔액/경쟁조건 방지
        try:
            db.execute("BEGIN IMMEDIATE")
            sender = db.execute("SELECT balance FROM users WHERE id = ?", (me["id"],)).fetchone()
            if sender["balance"] < amount:
                db.execute("ROLLBACK")
                flash("잔액이 부족합니다.")
                return redirect(url_for("wallet"))
            db.execute("UPDATE users SET balance = balance - ? WHERE id = ?", (amount, me["id"]))
            db.execute("UPDATE users SET balance = balance + ? WHERE id = ?", (amount, receiver["id"]))
            db.execute(
                "INSERT INTO transfers (sender_id, receiver_id, amount, created_at) VALUES (?,?,?,?)",
                (me["id"], receiver["id"], amount, now()),
            )
            db.execute("COMMIT")
        except sqlite3.Error:
            db.execute("ROLLBACK")
            flash("송금 처리 중 오류가 발생했습니다.")
            return redirect(url_for("wallet"))
        flash(f"{receiver['username']} 님에게 {amount}원을 송금했습니다.")
        return redirect(url_for("wallet"))

    history = db.execute(
        "SELECT t.*, s.username AS s_name, r.username AS r_name FROM transfers t "
        "JOIN users s ON s.id = t.sender_id JOIN users r ON r.id = t.receiver_id "
        "WHERE t.sender_id = ? OR t.receiver_id = ? ORDER BY t.id DESC LIMIT 30",
        (me["id"], me["id"]),
    ).fetchall()
    return render_template("wallet.html", history=history)


# ---------------------------------------------------------------- routes: admin
@app.route("/admin")
@admin_required
def admin():
    db = get_db()
    users = db.execute("SELECT * FROM users ORDER BY id").fetchall()
    items = db.execute(
        "SELECT i.*, u.username AS seller FROM items i JOIN users u ON u.id = i.seller_id ORDER BY i.id DESC"
    ).fetchall()
    reports = db.execute(
        "SELECT * FROM reports WHERE status = 'open' ORDER BY id DESC"
    ).fetchall()
    return render_template("admin.html", users=users, items=items, reports=reports)


@app.route("/admin/user/<int:user_id>/block", methods=["POST"])
@admin_required
def admin_block_user(user_id):
    db = get_db()
    target = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if target is None:
        abort(404)
    if target["is_admin"]:
        flash("관리자 계정은 차단할 수 없습니다.")
        return redirect(url_for("admin"))
    new = 0 if target["is_blocked"] else 1
    db.execute("UPDATE users SET is_blocked = ? WHERE id = ?", (new, user_id))
    db.commit()
    flash("사용자 차단 상태를 변경했습니다.")
    return redirect(url_for("admin"))


@app.route("/admin/item/<int:item_id>/block", methods=["POST"])
@admin_required
def admin_block_item(item_id):
    db = get_db()
    item = db.execute("SELECT * FROM items WHERE id = ?", (item_id,)).fetchone()
    if item is None:
        abort(404)
    new = 0 if item["is_blocked"] else 1
    db.execute("UPDATE items SET is_blocked = ? WHERE id = ?", (new, item_id))
    db.commit()
    flash("상품 차단 상태를 변경했습니다.")
    return redirect(url_for("admin"))


@app.route("/admin/report/<int:report_id>/resolve", methods=["POST"])
@admin_required
def admin_resolve_report(report_id):
    db = get_db()
    db.execute("UPDATE reports SET status = 'resolved' WHERE id = ?", (report_id,))
    db.commit()
    flash("신고를 처리했습니다.")
    return redirect(url_for("admin"))


# 업로드 파일은 정적 경로로만 제공(경로 조작 방지)
@app.route("/uploads/<path:name>")
def uploaded_file(name):
    return send_from_directory(UPLOAD_DIR, secure_filename(name))


@app.after_request
def security_headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "same-origin"
    return resp


if __name__ == "__main__":
    init_db()
    port = int(os.environ.get("PORT", "5000"))
    app.run(host="127.0.0.1", port=port, debug=False)
