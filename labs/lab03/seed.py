import json
from contextlib import closing

from labs.lab03.database import DATABASE_PATH, get_connection, initialize_database


def seed_database() -> None:
    initialize_database()
    json_path = DATABASE_PATH.parent / "seed.json"

    if not json_path.exists():
        print("Файл seed.json не знайдено!")
        return

    data = json.loads(json_path.read_text(encoding="utf-8"))

    with closing(get_connection()) as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT COUNT(*) FROM records")
        if cursor.fetchone()[0] > 0:
            print("База даних вже містить дані. Пропускаємо заповнення.")
            return

        try:
            with conn:
                for cat in data.get("categories", []):
                    conn.execute(
                        "INSERT INTO categories (id, name) VALUES (?, ?)",
                        (cat["id"], cat["name"]),
                    )
                for rec in data.get("records", []):
                    conn.execute(
                        """INSERT INTO records (code, title, category_id, value, status)
                           VALUES (?, ?, ?, ?, ?)""",
                        (
                            rec["code"],
                            rec["title"],
                            rec["category_id"],
                            rec["value"],
                            rec["status"],
                        ),
                    )
            print("Початкові дані успішно завантажено!")
        except Exception as e:
            print(f"Помилка під час заповнення бази: {e}")
            raise


if __name__ == "__main__":
    seed_database()
