import os
import secrets
import time

from flask import (
    Flask,
    abort,
    g,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from flask_login import (
    LoginManager,
    current_user,
    login_required,
    login_user,
    logout_user,
)
from itsdangerous import BadSignature, URLSafeTimedSerializer
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

from config import APP_NAME, VERSION, Config
from extensions import db, login_manager
from models import Area, City, Comment, Friendship, Message, Post, Region, User

app = Flask(__name__)
app.config.from_object(Config)
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024  # 5 МБ на загрузку
UPLOAD_DIR = os.path.join(app.root_path, "static", "uploads", "avatars")

# За обратным прокси (превью) доверяем заголовкам X-Forwarded-*
from werkzeug.middleware.proxy_fix import ProxyFix  # noqa: E402

app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

db.init_app(app)
login_manager.init_app(app)
login_manager.login_view = "login"
login_manager.login_message = "Пожалуйста, войдите, чтобы открыть эту страницу."
login_manager.login_message_category = "info"

login_manager.remember_cookie_duration = __import__("datetime").timedelta(days=30)
login_manager.REMEMBER_COOKIE_HTTPONLY = True
login_manager.REMEMBER_COOKIE_SAMESITE = "Lax"


# ---------------------------------------------------------------------------
# Запасная авторизация по подписанному токену в URL.
# Браузер за прокси превью может не сохранять cookie, из-за чего сессия
# терялась сразу после входа и пользователя снова выбрасывало на форму.
# ---------------------------------------------------------------------------
AUTH_TOKEN_MAX_AGE = 12 * 3600  # 12 часов


def _auth_serializer():
    return URLSafeTimedSerializer(app.secret_key, salt="auth-token")


def make_auth_token(user):
    return _auth_serializer().dumps({"uid": user.id, "pw": user.password_hash[-16:]})


def user_from_auth_token(token):
    if not token:
        return None
    try:
        data = _auth_serializer().loads(token, max_age=AUTH_TOKEN_MAX_AGE)
    except BadSignature:
        return None
    if not isinstance(data, dict):
        return None
    user = db.session.get(User, data.get("uid"))
    # Токен перестаёт действовать, если пароль сменили.
    if not user or user.password_hash[-16:] != data.get("pw"):
        return None
    return user


def url_with_token(endpoint, **values):
    """Строит URL, добавляя токен сессии, если cookie не работают."""
    url = url_for(endpoint, **values)
    token = getattr(g, "auth_token", None)
    # Статика и выгрузка токена не требуют — не ломаем кэширование.
    if token and endpoint not in ("static",):
        sep = "&" if "?" in url else "?"
        url = "%s%sauth=%s" % (url, sep, token)
    return url


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))


@app.context_processor
def inject_helpers():
    unread = 0
    if current_user.is_authenticated:
        unread = current_user.unread_count()
    return {
        "csrf_token": make_csrf_token(),
        "year": 2025,
        "unread_messages": unread,
        "auth_token": getattr(g, "auth_token", None) or "",
        "link": url_with_token,
        "app_version": VERSION,
        "app_name": APP_NAME,
    }


def _serializer():
    return URLSafeTimedSerializer(app.secret_key, salt="csrf-token")


def make_csrf_token():
    """CSRF-токен, подписанный секретным ключом приложения.

    Токен не хранится в cookie-сессии, поэтому формы работают даже если
    браузер не сохраняет/не возвращает cookie (например, за прокси превью).
    """
    return _serializer().dumps({"t": secrets.token_hex(8), "ts": int(time.time())})


def check_csrf_token(token, max_age=6 * 3600):
    if not token:
        return False
    try:
        data = _serializer().loads(token, max_age=max_age)
    except BadSignature:
        return False
    return isinstance(data, dict) and "t" in data


@app.before_request
def restore_auth_from_token():
    """Если cookie не пришли, восстанавливаем вход по токену из URL/формы."""
    g.auth_token = request.values.get("auth") or request.headers.get("X-Auth-Token")
    if current_user.is_authenticated:
        # Пользователь уже вошёл по cookie — токен в ссылках не нужен.
        g.auth_token = None
        return
    user = user_from_auth_token(g.auth_token)
    if user:
        login_user(user, remember=False)
        print("[AUTH] восстановлен по токену: %s" % user.username, flush=True)


@app.before_request
def log_incoming():
    """Диагностика: печатаем, что реально приходит от браузера/прокси."""
    has_cookie = bool(request.cookies.get("session"))
    print(
        "[REQ] %s %s host=%r scheme=%s xfp=%r cookie=%s form=%s"
        % (
            request.method,
            request.full_path,
            request.host,
            request.scheme,
            request.headers.get("X-Forwarded-Proto"),
            "yes" if has_cookie else "no",
            sorted(request.form.keys()) if request.method == "POST" else "-",
        ),
        flush=True,
    )


# Пути, где CSRF-токен необязателен: вход и регистрация. Их защищаем
# проверкой Origin/Referer, чтобы форма работала даже за прокси, который
# переписывает cookie или тело запроса.
CSRF_EXEMPT_PATHS = {"/login", "/register"}


def same_origin_request():
    """True, если запрос отправлен с нашей же страницы (по Origin/Referer)."""
    source = request.headers.get("Origin") or request.headers.get("Referer")
    if not source:
        # Некоторые прокси не передают эти заголовки — не блокируем.
        return True
    from urllib.parse import urlsplit

    host = (urlsplit(source).netloc or "").split(":")[0].lower()
    own = (request.host or "").split(":")[0].lower()
    if not host or not own:
        return True
    if host == own:
        return True
    # Превью может проксировать с другого поддомена того же сервиса.
    for suffix in (".e2b.app", ".e2b.dev", ".arena.ai"):
        if host.endswith(suffix) and own.endswith(suffix):
            return True
    return False


@app.before_request
def csrf_protect():
    if request.method not in ("POST", "PUT", "DELETE", "PATCH"):
        return
    token = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token")
    ok = check_csrf_token(token)
    print(
        "[CSRF] %s %s token_present=%s valid=%s origin_ok=%s"
        % (request.method, request.path, bool(token), ok, same_origin_request()),
        flush=True,
    )
    if ok:
        return
    # Формы входа/регистрации принимаем без токена, если запрос свой.
    if request.path in CSRF_EXEMPT_PATHS and same_origin_request():
        print("[CSRF] %s разрешён без токена (свой origin)" % request.path, flush=True)
        return
    abort(
        400,
        description=(
            "Форма устарела или была отправлена со стороннего сайта. "
            "Обновите страницу и попробуйте ещё раз."
        ),
    )


@app.after_request
def make_redirects_relative(response):
    """Делает заголовок Location относительным.

    За обратным прокси (превью) браузер пользователя не имеет доступа к
    127.0.0.1:5000, поэтому абсолютные редиректы ломают навигацию.
    """
    location = response.headers.get("Location")
    if location and response.status_code in (301, 302, 303, 307, 308):
        from urllib.parse import urlsplit, urlunsplit

        parts = urlsplit(location)
        if parts.scheme in ("http", "https") and parts.netloc:
            relative = urlunsplit(("", "", parts.path or "/", parts.query, parts.fragment))
            response.headers["Location"] = relative
    # Страницы с формами и редиректы не должны кэшироваться прокси:
    # иначе пользователь получит устаревший CSRF-токен и "Bad Request".
    if "text/html" in (response.headers.get("Content-Type") or ""):
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
        response.headers["Pragma"] = "no-cache"
    return response


@app.before_request
def check_host_header():
    """Защита от подмены Host, но без поломки превью-доменов Arena.

    Разрешаем localhost/127.0.0.1, внутреннюю сеть и домены превью.
    """
    host = (request.host or "").split(":")[0].lower()
    if not host:
        return
    allowed_suffixes = (
        "localhost",
        "127.0.0.1",
        "0.0.0.0",
        ".e2b.app",
        ".e2b.dev",
        ".arena.ai",
        ".are.na",
    )
    allowed_exact = {"localhost", "127.0.0.1", "0.0.0.0"}
    if host in allowed_exact or host.endswith(allowed_suffixes):
        return
    # Приватные сети песочницы (10.x, 172.16-31.x, 192.168.x) — ок.
    parts = host.split(".")
    if len(parts) == 4 and all(p.isdigit() for p in parts):
        a, b = int(parts[0]), int(parts[1])
        if a == 10 or (a == 172 and 16 <= b <= 31) or (a == 192 and b == 168):
            return
    abort(400, description="Недопустимый заголовок Host: %s" % host)


# ---------------------------------------------------------------------------
# Миграция схемы (добавление новых колонок в существующую SQLite-БД)
# ---------------------------------------------------------------------------
def ensure_schema():
    os.makedirs(UPLOAD_DIR, exist_ok=True)
    db.create_all()
    inspector = db.inspect(db.engine)
    existing = {c["name"] for c in inspector.get_columns("users")}
    with db.engine.begin() as conn:
        if "avatar_filename" not in existing:
            conn.execute(db.text("ALTER TABLE users ADD COLUMN avatar_filename VARCHAR(200)"))
        if "is_admin" not in existing:
            conn.execute(db.text("ALTER TABLE users ADD COLUMN is_admin BOOLEAN DEFAULT 0"))


def admin_required(fn):
    from functools import wraps

    @wraps(fn)
    @login_required
    def wrapper(*args, **kwargs):
        if not current_user.is_admin:
            abort(403)
        return fn(*args, **kwargs)

    return wrapper


ALLOWED_EXT = {"png", "jpg", "jpeg", "gif", "webp"}


def save_avatar(file):
    """Сохраняет загруженный аватар, возвращает имя файла или None."""
    if not file or not file.filename:
        return None
    ext = file.filename.rsplit(".", 1)[-1].lower() if "." in file.filename else ""
    if ext not in ALLOWED_EXT:
        flash("Недопустимый формат изображения (png/jpg/gif/webp).", "error")
        return None
    filename = f"user_{current_user.id}_{secrets.token_hex(6)}.{ext}"
    path = os.path.join(UPLOAD_DIR, filename)
    file.save(path)
    # Удаляем старый аватар, если был
    if current_user.avatar_filename:
        old = os.path.join(UPLOAD_DIR, current_user.avatar_filename)
        if os.path.exists(old):
            try:
                os.remove(old)
            except OSError:
                pass
    return filename


def validate_location(region_id, area_id, city_id):
    """Проверяет, что город действительно принадлежит области, а область — региону."""
    city = City.query.get(city_id)
    if not city:
        return None
    area = city.area
    region = area.region
    if str(area.id) != str(area_id) or str(region.id) != str(region_id):
        return None
    return city


# ---------------------------------------------------------------------------
# API для каскадных списков (регион -> область -> город)
# ---------------------------------------------------------------------------
@app.route("/api/areas/<int:region_id>")
def api_areas(region_id):
    areas = Area.query.filter_by(region_id=region_id).order_by(Area.name).all()
    return jsonify(areas=[{"id": a.id, "name": a.name} for a in areas])


@app.route("/api/cities/<int:area_id>")
def api_cities(area_id):
    cities = City.query.filter_by(area_id=area_id).order_by(City.name).all()
    return jsonify(cities=[{"id": c.id, "name": c.name} for c in cities])


# ---------------------------------------------------------------------------
# Аутентификация
# ---------------------------------------------------------------------------
@app.route("/health")
def health():
    """Проверка живости сервиса. Доступна без авторизации."""
    return jsonify(status="ok", app=APP_NAME, version=VERSION)


@app.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("feed"))
    if request.method == "POST":
        identifier = (request.form.get("identifier") or "").strip()
        password = request.form.get("password") or ""
        user = User.query.filter(
            (User.username == identifier) | (User.email == identifier)
        ).first()
        is_fetch = request.headers.get("X-Requested-With") == "fetch"

        if user and user.check_password(password):
            login_user(user, remember=True)
            token = make_auth_token(user)
            print("[LOGIN] ok user=%s id=%s" % (user.username, user.id), flush=True)
            # Токен в URL — страховка на случай, если браузер не сохранил cookie.
            return redirect(url_for("feed", auth=token))

        print(
            "[LOGIN] fail identifier=%r user_found=%s" % (identifier, bool(user)),
            flush=True,
        )
        message = "Неверный логин/email или пароль."
        if is_fetch:
            return (
                render_template(
                    "error.html", code=401, title="Не удалось войти", message=message
                ),
                401,
            )
        flash(message, "error")
    return render_template("auth/login.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    if current_user.is_authenticated:
        return redirect(url_for("feed"))
    regions = Region.query.order_by(Region.name).all()
    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        email = (request.form.get("email") or "").strip().lower()
        password = request.form.get("password") or ""
        first = (request.form.get("first_name") or "").strip()
        last = (request.form.get("last_name") or "").strip()
        region_id = request.form.get("region_id")
        area_id = request.form.get("area_id")
        city_id = request.form.get("city_id")

        errors = []
        if not username or len(username) < 3:
            errors.append("Логин должен быть не короче 3 символов.")
        if not email or "@" not in email:
            errors.append("Введите корректный email.")
        if len(password) < 6:
            errors.append("Пароль — минимум 6 символов.")
        if User.query.filter_by(username=username).first():
            errors.append("Такой логин уже занят.")
        if User.query.filter_by(email=email).first():
            errors.append("Этот email уже зарегистрирован.")
        city = validate_location(region_id, area_id, city_id) if city_id else None
        if not city:
            errors.append("Выберите регион, область и город.")

        if errors:
            print("[REGISTER] fail %s" % errors, flush=True)
            if request.headers.get("X-Requested-With") == "fetch":
                return (
                    render_template(
                        "error.html",
                        code=400,
                        title="Не удалось зарегистрироваться",
                        message=" ".join(errors),
                    ),
                    400,
                )
            for e in errors:
                flash(e, "error")
            return render_template("auth/register.html", regions=regions)

        print("[REGISTER] ok username=%s city_id=%s" % (username, city.id), flush=True)
        user = User(
            username=username,
            email=email,
            first_name=first or None,
            last_name=last or None,
            city_id=city.id,
        )
        user.set_password(password)
        db.session.add(user)
        db.session.commit()
        login_user(user, remember=True)
        print("[REGISTER] вошёл user=%s" % user.username, flush=True)
        return redirect(url_for("feed", auth=make_auth_token(user)))
    return render_template("auth/register.html", regions=regions)


@app.route("/logout")
@login_required
def logout():
    logout_user()
    return redirect(url_for("login"))


# ---------------------------------------------------------------------------
# Лента (главная страница)
# ---------------------------------------------------------------------------
@app.route("/")
@app.route("/feed")
@login_required
def feed():
    friend_ids = current_user.accepted_friend_ids()
    friend_ids.add(current_user.id)
    posts = (
        Post.query.filter(Post.author_id.in_(friend_ids))
        .order_by(Post.created_at.desc())
        .limit(100)
        .all()
    )
    return render_template("feed.html", posts=posts)


@app.route("/post/create", methods=["POST"])
@login_required
def create_post():
    body = (request.form.get("body") or "").strip()
    if not body:
        flash("Пост не может быть пустым.", "error")
    else:
        post = Post(author_id=current_user.id, body=body)
        db.session.add(post)
        db.session.commit()
        flash("Пост опубликован.", "success")
    return redirect(url_for("feed"))


@app.route("/post/<int:post_id>/delete", methods=["POST"])
@login_required
def delete_post(post_id):
    post = Post.query.get_or_404(post_id)
    if post.author_id != current_user.id and not current_user.is_admin:
        abort(403)
    db.session.delete(post)
    db.session.commit()
    flash("Пост удалён.", "info")
    return redirect(url_for("feed"))


# ---------------------------------------------------------------------------
# Комментарии к постам
# ---------------------------------------------------------------------------
@app.route("/post/<int:post_id>", methods=["GET", "POST"])
@login_required
def post_detail(post_id):
    post = Post.query.get_or_404(post_id)
    if request.method == "POST":
        body = (request.form.get("body") or "").strip()
        if body:
            db.session.add(Comment(post_id=post.id, author_id=current_user.id, body=body))
            db.session.commit()
            flash("Комментарий добавлен.", "success")
        else:
            flash("Комментарий не может быть пустым.", "error")
        return redirect(url_for("post_detail", post_id=post.id))
    comments = post.comments.order_by(Comment.created_at.asc()).all()
    return render_template("post_detail.html", post=post, comments=comments)


@app.route("/comment/<int:comment_id>/delete", methods=["POST"])
@login_required
def delete_comment(comment_id):
    comment = Comment.query.get_or_404(comment_id)
    if comment.author_id != current_user.id and not current_user.is_admin:
        abort(403)
    post_id = comment.post_id
    db.session.delete(comment)
    db.session.commit()
    flash("Комментарий удалён.", "info")
    return redirect(url_for("post_detail", post_id=post_id))


# ---------------------------------------------------------------------------
# Личные сообщения
# ---------------------------------------------------------------------------
@app.route("/messages")
@login_required
def messages():
    involved = Message.query.filter(
        (Message.sender_id == current_user.id) | (Message.recipient_id == current_user.id)
    ).order_by(Message.created_at.desc()).all()
    threads = {}
    for m in involved:
        other_id = m.sender_id if m.sender_id != current_user.id else m.recipient_id
        if other_id not in threads:
            threads[other_id] = {"last": m, "unread": 0}
        if m.recipient_id == current_user.id and not m.read:
            threads[other_id]["unread"] += 1
    users = User.query.filter(User.id.in_(threads.keys())).all() if threads else []
    thread_list = []
    for u in users:
        t = threads[u.id]
        thread_list.append({"user": u, "last": t["last"], "unread": t["unread"]})
    thread_list.sort(key=lambda x: x["last"].created_at, reverse=True)
    return render_template("messages.html", threads=thread_list)


@app.route("/messages/<int:user_id>", methods=["GET", "POST"])
@login_required
def message_thread(user_id):
    other = User.query.get_or_404(user_id)
    if other.id == current_user.id:
        abort(400)
    if request.method == "POST":
        body = (request.form.get("body") or "").strip()
        if body:
            db.session.add(
                Message(sender_id=current_user.id, recipient_id=other.id, body=body)
            )
            db.session.commit()
            flash("Сообщение отправлено.", "success")
        return redirect(url_for("message_thread", user_id=other.id))
    # Помечаем входящие как прочитанные
    Message.query.filter_by(
        sender_id=other.id, recipient_id=current_user.id, read=False
    ).update({"read": True})
    db.session.commit()
    thread = (
        Message.query.filter(
            (Message.sender_id == current_user.id) & (Message.recipient_id == other.id)
            | (Message.sender_id == other.id) & (Message.recipient_id == current_user.id)
        )
        .order_by(Message.created_at.asc())
        .all()
    )
    return render_template("message_thread.html", other=other, thread=thread)


# ---------------------------------------------------------------------------
# Админка
# ---------------------------------------------------------------------------
@app.route("/admin")
@admin_required
def admin_dashboard():
    stats = {
        "users": User.query.count(),
        "posts": Post.query.count(),
        "comments": Comment.query.count(),
        "messages": Message.query.count(),
        "regions": Region.query.count(),
        "areas": Area.query.count(),
        "cities": City.query.count(),
    }
    recent_users = User.query.order_by(User.created_at.desc()).limit(10).all()
    return render_template("admin/dashboard.html", stats=stats, recent_users=recent_users)


@app.route("/admin/users")
@admin_required
def admin_users():
    users = User.query.order_by(User.created_at.desc()).all()
    return render_template("admin/users.html", users=users)


@app.route("/admin/users/<int:user_id>/delete", methods=["POST"])
@admin_required
def admin_delete_user(user_id):
    user = User.query.get_or_404(user_id)
    if user.id == current_user.id:
        flash("Нельзя удалить самого себя.", "error")
        return redirect(url_for("admin_users"))
    db.session.delete(user)
    db.session.commit()
    flash("Пользователь удалён.", "info")
    return redirect(url_for("admin_users"))


@app.route("/admin/users/<int:user_id>/admin", methods=["POST"])
@admin_required
def admin_toggle_admin(user_id):
    user = User.query.get_or_404(user_id)
    if user.id == current_user.id:
        flash("Нельзя снять права админа с себя.", "error")
        return redirect(url_for("admin_users"))
    user.is_admin = not user.is_admin
    db.session.commit()
    flash("Права администратора обновлены.", "success")
    return redirect(url_for("admin_users"))


@app.route("/admin/geo", methods=["GET", "POST"])
@admin_required
def admin_geo():
    if request.method == "POST":
        action = request.form.get("action")
        if action == "add_region":
            name = (request.form.get("name") or "").strip()
            if name and not Region.query.filter_by(name=name).first():
                db.session.add(Region(name=name))
                db.session.commit()
                flash("Регион добавлен.", "success")
        elif action == "add_area":
            name = (request.form.get("name") or "").strip()
            region_id = request.form.get("region_id", type=int)
            if name and region_id:
                db.session.add(Area(name=name, region_id=region_id))
                db.session.commit()
                flash("Область добавлена.", "success")
        elif action == "add_city":
            name = (request.form.get("name") or "").strip()
            area_id = request.form.get("area_id", type=int)
            if name and area_id:
                db.session.add(City(name=name, area_id=area_id))
                db.session.commit()
                flash("Город добавлен.", "success")
        elif action == "delete_city":
            city_id = request.form.get("city_id", type=int)
            c = City.query.get(city_id)
            if c:
                db.session.delete(c)
                db.session.commit()
                flash("Город удалён.", "info")
        return redirect(url_for("admin_geo"))
    regions = Region.query.order_by(Region.name).all()
    return render_template("admin/geo.html", regions=regions)


@app.route("/admin/posts")
@admin_required
def admin_posts():
    posts = Post.query.order_by(Post.created_at.desc()).limit(200).all()
    return render_template("admin/posts.html", posts=posts)


@app.route("/admin/posts/<int:post_id>/delete", methods=["POST"])
@admin_required
def admin_delete_post(post_id):
    post = Post.query.get_or_404(post_id)
    db.session.delete(post)
    db.session.commit()
    flash("Пост удалён.", "info")
    return redirect(url_for("admin_posts"))


# ---------------------------------------------------------------------------
# Профиль пользователя
# ---------------------------------------------------------------------------
@app.route("/u/<username>")
@login_required
def profile(username):
    user = User.query.filter_by(username=username).first_or_404()
    status = current_user.friend_status(user)
    friend_ids = user.accepted_friend_ids()
    friends = User.query.filter(User.id.in_(friend_ids)).all() if friend_ids else []
    posts = user.posts.order_by(Post.created_at.desc()).limit(50).all()
    return render_template(
        "profile.html", user=user, status=status, friends=friends, posts=posts
    )


@app.route("/settings", methods=["GET", "POST"])
@login_required
def settings():
    regions = Region.query.order_by(Region.name).all()
    if request.method == "POST":
        current_user.first_name = (request.form.get("first_name") or "").strip() or None
        current_user.last_name = (request.form.get("last_name") or "").strip() or None
        current_user.bio = (request.form.get("bio") or "").strip() or None
        color = request.form.get("avatar_color") or "#4f46e5"
        current_user.avatar_color = color

        if request.form.get("remove_avatar") and current_user.avatar_filename:
            old = os.path.join(UPLOAD_DIR, current_user.avatar_filename)
            if os.path.exists(old):
                try:
                    os.remove(old)
                except OSError:
                    pass
            current_user.avatar_filename = None
        elif request.files.get("avatar"):
            filename = save_avatar(request.files["avatar"])
            if filename:
                current_user.avatar_filename = filename

        city = validate_location(
            request.form.get("region_id"),
            request.form.get("area_id"),
            request.form.get("city_id"),
        )
        if city:
            current_user.city_id = city.id
        else:
            flash("Город не выбран или указан неверно.", "error")
            return render_template("settings.html", regions=regions)
        db.session.commit()
        flash("Профиль сохранён.", "success")
        return redirect(url_for("profile", username=current_user.username))
    return render_template("settings.html", regions=regions)


# ---------------------------------------------------------------------------
# Каталог пользователей (с фильтром по географии)
# ---------------------------------------------------------------------------
@app.route("/people")
@login_required
def people():
    regions = Region.query.order_by(Region.name).all()
    region_id = request.args.get("region_id", type=int)
    area_id = request.args.get("area_id", type=int)
    city_id = request.args.get("city_id", type=int)
    q = (request.args.get("q") or "").strip()

    query = User.query
    if city_id:
        query = query.filter_by(city_id=city_id)
    elif area_id:
        city_ids = [c.id for c in City.query.filter_by(area_id=area_id).all()]
        query = query.filter(User.city_id.in_(city_ids))
    elif region_id:
        area_ids = [a.id for a in Area.query.filter_by(region_id=region_id).all()]
        city_ids = [
            c.id for c in City.query.filter(City.area_id.in_(area_ids)).all()
        ]
        query = query.filter(User.city_id.in_(city_ids))
    if q:
        like = f"%{q}%"
        query = query.filter(
            (User.username.ilike(like))
            | (User.first_name.ilike(like))
            | (User.last_name.ilike(like))
        )
    users = query.order_by(User.username).limit(200).all()
    return render_template(
        "people.html",
        users=users,
        regions=regions,
        region_id=region_id,
        area_id=area_id,
        city_id=city_id,
        q=q,
    )


# ---------------------------------------------------------------------------
# Друзья / подписки
# ---------------------------------------------------------------------------
@app.route("/friends")
@login_required
def friends():
    incoming = [
        f.requester
        for f in Friendship.query.filter_by(
            addressee_id=current_user.id, status="pending"
        ).all()
    ]
    outgoing = [
        f.addressee
        for f in Friendship.query.filter_by(
            requester_id=current_user.id, status="pending"
        ).all()
    ]
    friend_ids = current_user.accepted_friend_ids()
    accepted = User.query.filter(User.id.in_(friend_ids)).all() if friend_ids else []
    return render_template(
        "friends.html", incoming=incoming, outgoing=outgoing, accepted=accepted
    )


@app.route("/friends/request/<int:user_id>", methods=["POST"])
@login_required
def friend_request(user_id):
    other = User.query.get_or_404(user_id)
    if current_user.id == user_id:
        abort(400)
    if current_user.friend_status(other) == "none":
        db.session.add(
            Friendship(requester_id=current_user.id, addressee_id=user_id, status="pending")
        )
        db.session.commit()
        flash(f"Заявка в друзья отправлена {other.username}.", "success")
    return redirect(request.referrer or url_for("people"))


@app.route("/friends/accept/<int:user_id>", methods=["POST"])
@login_required
def friend_accept(user_id):
    f = Friendship.query.filter_by(
        requester_id=user_id, addressee_id=current_user.id, status="pending"
    ).first_or_404()
    f.status = "accepted"
    db.session.commit()
    flash("Заявка принята.", "success")
    return redirect(url_for("friends"))


@app.route("/friends/decline/<int:user_id>", methods=["POST"])
@login_required
def friend_decline(user_id):
    f = Friendship.query.filter_by(
        requester_id=user_id, addressee_id=current_user.id, status="pending"
    ).first_or_404()
    db.session.delete(f)
    db.session.commit()
    flash("Заявка отклонена.", "info")
    return redirect(url_for("friends"))


@app.route("/friends/remove/<int:user_id>", methods=["POST"])
@login_required
def friend_remove(user_id):
    f = Friendship.query.filter(
        Friendship.status == "accepted",
        (
            (Friendship.requester_id == current_user.id)
            & (Friendship.addressee_id == user_id)
        )
        | (
            (Friendship.requester_id == user_id)
            & (Friendship.addressee_id == current_user.id)
        ),
    ).first_or_404()
    db.session.delete(f)
    db.session.commit()
    flash("Пользователь удалён из друзей.", "info")
    return redirect(request.referrer or url_for("friends"))


# ---------------------------------------------------------------------------
# Обработчики ошибок
# ---------------------------------------------------------------------------
ERROR_TITLES = {
    400: "Некорректный запрос",
    403: "Доступ запрещён",
    404: "Страница не найдена",
    413: "Слишком большой файл",
    500: "Ошибка сервера",
}


def render_error(code, message=None):
    description = message
    if not description:
        description = (
            "Обновите страницу и попробуйте ещё раз. Если ошибка повторяется, "
            "очистите cookie для этого сайта."
        )
    return (
        render_template(
            "error.html",
            code=code,
            title=ERROR_TITLES.get(code, "Ошибка"),
            message=description,
        ),
        code,
    )


@app.errorhandler(400)
def handle_400(e):
    return render_error(400, getattr(e, "description", None))


@app.errorhandler(403)
def handle_403(e):
    return render_error(403, "У вас нет прав для этого действия.")


@app.errorhandler(404)
def handle_404(e):
    return render_error(404, "Такой страницы нет или она была удалена.")


@app.errorhandler(413)
def handle_413(e):
    return render_error(413, "Файл слишком большой — максимум 5 МБ.")


# ---------------------------------------------------------------------------
# Запуск
# ---------------------------------------------------------------------------
with app.app_context():
    ensure_schema()


if __name__ == "__main__":
    # Режим разработки: FLASK_DEBUG=1 python app.py
    debug = os.environ.get("FLASK_DEBUG", "0") == "1"
    host = os.environ.get("HOST", "0.0.0.0")
    port = int(os.environ.get("PORT", "5000"))
    if debug:
        app.run(host=host, port=port, debug=True, threaded=True)
    else:
        # production-сервер: стабильно работает за прокси превью
        from waitress import serve

        serve(app, host=host, port=port, threads=8, ident="Goroda")
