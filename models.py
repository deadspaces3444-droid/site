import datetime

from extensions import db


# ---------------------------------------------------------------------------
# География: Регион -> Область/Субъект -> Город
# ---------------------------------------------------------------------------
class Region(db.Model):
    __tablename__ = "regions"
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(120), nullable=False, unique=True)
    areas = db.relationship(
        "Area", backref="region", lazy="dynamic", cascade="all, delete-orphan"
    )


class Area(db.Model):
    __tablename__ = "areas"
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(120), nullable=False)
    region_id = db.Column(db.Integer, db.ForeignKey("regions.id"), nullable=False)
    cities = db.relationship(
        "City", backref="area", lazy="dynamic", cascade="all, delete-orphan"
    )
    __table_args__ = (db.UniqueConstraint("name", "region_id", name="uq_area_region"),)


class City(db.Model):
    __tablename__ = "cities"
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(120), nullable=False)
    area_id = db.Column(db.Integer, db.ForeignKey("areas.id"), nullable=False)
    users = db.relationship("User", backref="city", lazy="dynamic")
    __table_args__ = (db.UniqueConstraint("name", "area_id", name="uq_city_area"),)


# ---------------------------------------------------------------------------
# Пользователи
# ---------------------------------------------------------------------------
class User(db.Model):
    __tablename__ = "users"
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False, index=True)
    email = db.Column(db.String(200), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(256), nullable=False)
    first_name = db.Column(db.String(80))
    last_name = db.Column(db.String(80))
    bio = db.Column(db.Text)
    avatar_color = db.Column(db.String(7), default="#4f46e5")
    avatar_filename = db.Column(db.String(200))
    is_admin = db.Column(db.Boolean, default=False)
    city_id = db.Column(db.Integer, db.ForeignKey("cities.id"))
    created_at = db.Column(db.DateTime, default=datetime.datetime.utcnow)

    posts = db.relationship(
        "Post", backref="author", lazy="dynamic", cascade="all, delete-orphan"
    )
    comments = db.relationship(
        "Comment",
        foreign_keys="Comment.author_id",
        back_populates="author",
        lazy="dynamic",
        cascade="all, delete-orphan",
    )
    sent_messages = db.relationship(
        "Message",
        foreign_keys="Message.sender_id",
        back_populates="sender",
        lazy="dynamic",
        cascade="all, delete-orphan",
    )
    received_messages = db.relationship(
        "Message",
        foreign_keys="Message.recipient_id",
        back_populates="recipient",
        lazy="dynamic",
        cascade="all, delete-orphan",
    )
    sent_friend = db.relationship(
        "Friendship",
        foreign_keys="Friendship.requester_id",
        backref="requester",
        lazy="dynamic",
        cascade="all, delete-orphan",
    )
    received_friend = db.relationship(
        "Friendship",
        foreign_keys="Friendship.addressee_id",
        backref="addressee",
        lazy="dynamic",
        cascade="all, delete-orphan",
    )

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)

    @property
    def full_name(self):
        parts = [p for p in (self.first_name, self.last_name) if p]
        return " ".join(parts) if parts else self.username

    @property
    def location(self):
        if not self.city:
            return ""
        c, a, r = self.city, self.city.area, self.city.area.region
        return f"{c.name}, {a.name}, {r.name}"

    def friend_status(self, other):
        """Возвращает: self | none | pending_sent | pending_received | accepted"""
        if self.id == other.id:
            return "self"
        f = Friendship.query.filter(
            db.or_(
                db.and_(
                    Friendship.requester_id == self.id,
                    Friendship.addressee_id == other.id,
                ),
                db.and_(
                    Friendship.requester_id == other.id,
                    Friendship.addressee_id == self.id,
                ),
            )
        ).first()
        if not f:
            return "none"
        if f.status == "accepted":
            return "accepted"
        return "pending_sent" if f.requester_id == self.id else "pending_received"

    def accepted_friend_ids(self):
        ids = set()
        for f in Friendship.query.filter_by(status="accepted").all():
            if f.requester_id == self.id:
                ids.add(f.addressee_id)
            elif f.addressee_id == self.id:
                ids.add(f.requester_id)
        return ids

    def is_authenticated(self):
        return True

    def is_active(self):
        return True

    def is_anonymous(self):
        return False

    def get_id(self):
        return str(self.id)

    def unread_count(self):
        from models import Message  # local import to avoid cycle at module load

        return Message.query.filter_by(
            recipient_id=self.id, read=False
        ).count()


# ---------------------------------------------------------------------------
# Дружба (заявка -> принято)
# ---------------------------------------------------------------------------
class Friendship(db.Model):
    __tablename__ = "friendships"
    id = db.Column(db.Integer, primary_key=True)
    requester_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    addressee_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    status = db.Column(db.String(20), default="pending", nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.datetime.utcnow)
    __table_args__ = (
        db.UniqueConstraint("requester_id", "addressee_id", name="uq_friend_pair"),
    )


# ---------------------------------------------------------------------------
# Посты / статусы
# ---------------------------------------------------------------------------
class Post(db.Model):
    __tablename__ = "posts"
    id = db.Column(db.Integer, primary_key=True)
    author_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    body = db.Column(db.Text, nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.datetime.utcnow, index=True)
    comments = db.relationship(
        "Comment", backref="post", lazy="dynamic", cascade="all, delete-orphan"
    )


class Comment(db.Model):
    __tablename__ = "comments"
    id = db.Column(db.Integer, primary_key=True)
    post_id = db.Column(db.Integer, db.ForeignKey("posts.id"), nullable=False, index=True)
    author_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    body = db.Column(db.Text, nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.datetime.utcnow, index=True)
    author = db.relationship("User", foreign_keys=[author_id], back_populates="comments")


class Message(db.Model):
    __tablename__ = "messages"
    id = db.Column(db.Integer, primary_key=True)
    sender_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    recipient_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    body = db.Column(db.Text, nullable=False)
    read = db.Column(db.Boolean, default=False)
    created_at = db.Column(db.DateTime, default=datetime.datetime.utcnow, index=True)
    sender = db.relationship("User", foreign_keys=[sender_id], back_populates="sent_messages")
    recipient = db.relationship("User", foreign_keys=[recipient_id], back_populates="received_messages")


# Импортируем хеширование здесь, чтобы не создавать циклический импорт вверху.
from werkzeug.security import generate_password_hash, check_password_hash  # noqa: E402
