import os

BASE_DIR = os.path.abspath(os.path.dirname(__file__))


class Config:
    # Секретный ключ сессий/CSRF. В проде задайте через переменную окружения.
    SECRET_KEY = os.environ.get("SECRET_KEY", "dev-secret-key-change-me-1234567890")
    # SQLite база внутри репозитория.
    SQLALCHEMY_DATABASE_URI = os.environ.get(
        "DATABASE_URL", "sqlite:///" + os.path.join(BASE_DIR, "app.db")
    )
    SQLALCHEMY_TRACK_MODIFICATIONS = False
