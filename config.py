import os

BASE_DIR = os.path.abspath(os.path.dirname(__file__))

# Версия приложения. Первый публичный релиз.
VERSION = "0.0.1"
APP_NAME = "Города"


def _secret_key():
    """Секретный ключ берём из окружения, иначе генерируем и храним в файле.

    Это важно: если ключ меняется при каждом перезапуске (например, при
    автоперезагрузке в debug-режиме), все выданные сессии и CSRF-токены
    перестают быть валидными и пользователь получает "Bad Request".
    """
    env_key = os.environ.get("SECRET_KEY")
    if env_key:
        return env_key
    path = os.path.join(BASE_DIR, ".secret_key")
    if os.path.exists(path):
        try:
            key = open(path, "r", encoding="utf-8").read().strip()
            if key:
                return key
        except OSError:
            pass
    key = os.urandom(32).hex()
    try:
        with open(path, "w", encoding="utf-8") as f:
            f.write(key)
        os.chmod(path, 0o600)
    except OSError:
        pass
    return key


class Config:
    # Секретный ключ сессий/CSRF. В проде задайте через переменную окружения.
    SECRET_KEY = _secret_key()
    # SQLite база внутри репозитория.
    SQLALCHEMY_DATABASE_URI = os.environ.get(
        "DATABASE_URL", "sqlite:///" + os.path.join(BASE_DIR, "app.db")
    )
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # Cookie сессии: без Secure, чтобы вход работал и по https (за прокси
    # превью), и по http (локальный запуск).
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = False

    # За обратным прокси (превью) реальная схема и хост приходят в
    # заголовках X-Forwarded-*.
    PREFERRED_URL_SCHEME = "https"
