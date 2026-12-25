import os
import secrets

from flask import (
    Flask,
    abort,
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
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

from config import Config
from extensions import db, login_manager
from models import Area, City, Comment, Friendship, Message, Post, Region, User

app = Flask(__name__)
app.config.from_object(Config)
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024  # 5 МБ на загрузку
UPLOAD_DIR = os.path.join(app.root_path, "static", "uploads", "avatars")

db.init_app(app)
login_manager.init_app(app)
login_manager.login_view = "login"
login_manager.login_message = "Пожалуйста, войдите, чтобы открыть эту страницу."
login_manager.login_message_category = "info"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))


@app.context_processor
def inject_helpers():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(16)
    unread = 0
    if current_user.is_authenticated:
        unread = current_user.unread_count()
    return {
        "csrf_token": session["csrf_token"],
        "year": 2025,
        "unread_messages": unread,
    }


@app.before_request
def csrf_protect():
    if request.method not in ("POST", "PUT", "DELETE", "PATCH"):
        return
    token = session.get("csrf_token")
    if not token or token != request.form.get("csrf_token"):
        abort(400)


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
        if user and check_password_hash(user.password_hash, password):
            login_user(user)
            flash("С возвращением!", "success")
            return redirect(url_for("feed"))
        flash("Неверный логин/email или пароль.", "error")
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
            for e in errors:
                flash(e, "error")
            return render_template("auth/register.html", regions=regions)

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
        login_user(user)
        flash("Аккаунт создан. Добро пожаловать!", "success")
        return redirect(url_for("feed"))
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
# Запуск
# ---------------------------------------------------------------------------
with app.app_context():
    ensure_schema()


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
