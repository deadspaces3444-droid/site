"""Наполнение базы географией и демо-пользователями.

Запуск:  python seed.py
"""

from app import app, db
from models import Area, City, Comment, Friendship, Message, Post, Region, User


GEOGRAPHY = {
    "Сибирский федеральный округ": {
        "Новосибирская область": ["Новосибирск", "Бердск", "Искитим"],
        "Кемеровская область": ["Кемерово", "Новокузнецк"],
        "Томская область": ["Томск", "Северск"],
    },
    "Центральный федеральный округ": {
        "Московская область": ["Москва", "Подольск", "Химки"],
        "Воронежская область": ["Воронеж", "Липецк"],
    },
    "Приволжский федеральный округ": {
        "Республика Татарстан": ["Казань", "Набережные Челны"],
        "Нижегородская область": ["Нижний Новгород", "Дзержинск"],
    },
}

DEMO_USERS = [
    ("alex", "alex@example.com", "Алексей", "Морозов", "Новосибирск",
     "Люблю горы, Python и утренний кофе."),
    ("maria", "maria@example.com", "Мария", "Иванова", "Москва",
     "Дизайнер интерфейсов. Пишу про продукты и людей."),
    ("dmitry", "dmitry@example.com", "Дмитрий", "Петров", "Казань",
     "Бэкенд-разработчик, играю на гитаре."),
    ("elena", "elena@example.com", "Елена", "Соколова", "Томск",
     "Учитель математики, мама двоих детей."),
    ("ivan", "ivan@example.com", "Иван", "Кузнецов", "Кемерово",
     "Студент, увлекаюсь киберспортом."),
    ("olga", "olga@example.com", "Ольга", "Новикова", "Воронеж",
     "Фотограф, путешествую по России."),
    ("sergey", "sergey@example.com", "Сергей", "Орлов", "Нижний Новгород",
     "Предприниматель, основатель стартапа."),
    ("anna", "anna@example.com", "Анна", "Васильева", "Бердск",
     "Врач, бегун на длинные дистанции."),
]

DEMO_POSTS = {
    "alex": [
        "Сегодня закончил рефакторинг бэкенда — стало в 2 раза быстрее!",
        "Кто едет зимой в горы? Поделитесь локацией 🏔️",
    ],
    "maria": [
        "Новый дизайн-система почти готова, скоро покажу.",
        "Читаю про когнитивные искажения в продуктах. Рекомендую.",
    ],
    "dmitry": [
        "Сыграл сегодня на акустике 3 часа. Отличный вечер 🎸",
        "Микросервисы — это круто, но не забывайте про мониторинг.",
    ],
    "elena": [
        "Уроки прошли отлично, дети сдали контрольную на отлично!",
        "Готовлю пироги в выходные, рецепт скину в следующем посте.",
    ],
    "olga": [
        "Фотосессия на рассвете — лучшее, что я сняла в этом году 📷",
        "Планирую поездку на Байкал, кто был — подскажите маршрут.",
    ],
    "sergey": [
        "Запустили новую фичу, первые пользователи уже тестируют 🚀",
        "Совет основателям: делайте меньше, но чаще.",
    ],
}

FRIENDSHIPS = [
    ("alex", "maria"),
    ("alex", "dmitry"),
    ("maria", "sergey"),
    ("dmitry", "ivan"),
    ("elena", "anna"),
    ("olga", "sergey"),
]

# (автор поста, кто комментирует, текст)
DEMO_COMMENTS = [
    ("alex", "maria", "Круто! Расскажешь, что именно оптимизировал?"),
    ("alex", "dmitry", "Тоже хочу посмотреть на твой профайлер."),
    ("maria", "alex", "Ждём с нетерпением!"),
    ("olga", "sergey", "На Байкале был в июле — советую Куркут."),
]

# (отправитель, получатель, текст)
DEMO_MESSAGES = [
    ("alex", "maria", "Привет! Посмотрел твою дизайн-систему — очень нравится."),
    ("maria", "alex", "Спасибо! Могу показать в четверг, если удобно."),
    ("alex", "maria", "Договорились, в 18:00?"),
    ("dmitry", "alex", "Привет, скинь, пожалуйста, ссылку на тот доклад про микросервисы."),
    ("alex", "dmitry", "Привет! Вот она, смотри в закладках 🙂"),
]


def seed():
    with app.app_context():
        db.create_all()
        if Region.query.first():
            print("База уже заполнена, пропускаю.")
            return

        # География
        city_map = {}
        for region_name, areas in GEOGRAPHY.items():
            region = Region(name=region_name)
            db.session.add(region)
            db.session.flush()
            for area_name, cities in areas.items():
                area = Area(name=area_name, region_id=region.id)
                db.session.add(area)
                db.session.flush()
                for city_name in cities:
                    city = City(name=city_name, area_id=area.id)
                    db.session.add(city)
                    db.session.flush()
                    city_map[city_name] = city.id

        # Пользователи
        user_map = {}
        for username, email, first, last, city_name, bio in DEMO_USERS:
            u = User(
                username=username,
                email=email,
                first_name=first,
                last_name=last,
                bio=bio,
                city_id=city_map[city_name],
                avatar_color="#4f46e5",
            )
            u.set_password("password123")
            db.session.add(u)
            db.session.flush()
            user_map[username] = u.id

        # Посты
        for username, texts in DEMO_POSTS.items():
            for text in texts:
                db.session.add(Post(author_id=user_map[username], body=text))

        # Дружба (заявка от первого ко второму, сразу принята)
        for a, b in FRIENDSHIPS:
            db.session.add(
                Friendship(
                    requester_id=user_map[a],
                    addressee_id=user_map[b],
                    status="accepted",
                )
            )

        # Демо-комментарии
        first_posts = {p.author_id: p for p in Post.query.all()}
        for (post_author, commenter, text) in DEMO_COMMENTS:
            target = first_posts.get(user_map[post_author])
            if target:
                db.session.add(
                    Comment(
                        post_id=target.id,
                        author_id=user_map[commenter],
                        body=text,
                    )
                )

        # Демо-сообщения
        for sender, recipient, text in DEMO_MESSAGES:
            db.session.add(
                Message(
                    sender_id=user_map[sender],
                    recipient_id=user_map[recipient],
                    body=text,
                    read=True,
                )
            )

        # alex — администратор
        User.query.filter_by(username="alex").first().is_admin = True

        db.session.commit()
        print("Готово! Созданы регионы, города и демо-пользователи.")
        print("Демо-аккаунты (пароль для всех: password123):")
        for username, email, *_ in DEMO_USERS:
            print(f"  {username} / {email}")
        print("Администратор: alex")


if __name__ == "__main__":
    seed()
