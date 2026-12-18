import sqlite3
from contextlib import closing

from labs.lab03.database import get_connection


def get_categories() -> list[dict]:
    with closing(get_connection()) as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT id, name FROM categories ORDER BY id ASC")
        return [{"id": row[0], "name": row[1]} for row in cursor.fetchall()]


def create_category(name: str) -> int:
    with closing(get_connection()) as conn:
        try:
            with conn:
                cursor = conn.execute(
                    "INSERT INTO categories (name) VALUES (?)", (name,)
                )
                return cursor.lastrowid
        except sqlite3.IntegrityError:
            raise ValueError("Категорія з такою назвою вже існує.")


def delete_category(category_id: int) -> bool:
    with closing(get_connection()) as conn:
        try:
            with conn:
                cursor = conn.execute(
                    "DELETE FROM categories WHERE id = ?", (category_id,)
                )
                return cursor.rowcount > 0
        except sqlite3.IntegrityError:
            raise ValueError("Неможливо видалити категорію, яка містить записи.")


def get_records(
    category_id: int | None = None,
    status: str | None = None,
    min_value: float | None = None,
    q: str | None = None,
    limit: int = 20,
    offset: int = 0,
) -> list[dict]:
    with closing(get_connection()) as conn:
        cursor = conn.cursor()
        query = """
            SELECT r.id, r.code, r.title, r.category_id, r.value, r.status, c.name
            FROM records r
            JOIN categories c ON r.category_id = c.id
            WHERE 1=1
        """
        params = []

        if category_id is not None:
            query += " AND r.category_id = ?"
            params.append(category_id)
        if status is not None:
            query += " AND r.status = ?"
            params.append(status)
        if min_value is not None:
            query += " AND r.value >= ?"
            params.append(min_value)
        if q is not None:
            query += " AND instr(r.title, ?) > 0"
            params.append(q)

        query += " ORDER BY r.id ASC LIMIT ? OFFSET ?"
        params.extend([limit, offset])

        cursor.execute(query, params)
        rows = cursor.fetchall()
        return [
            {
                "id": r[0],
                "code": r[1],
                "title": r[2],
                "category_id": r[3],
                "value": r[4],
                "status": r[5],
                "category_name": r[6],
            }
            for r in rows
        ]


def get_record_by_id(record_id: int) -> dict | None:
    with closing(get_connection()) as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT r.id, r.code, r.title, r.category_id, r.value, r.status, c.name
            FROM records r
            JOIN categories c ON r.category_id = c.id
            WHERE r.id = ?
        """,
            (record_id,),
        )
        row = cursor.fetchone()
        if not row:
            return None
        return {
            "id": row[0],
            "code": row[1],
            "title": row[2],
            "category_id": row[3],
            "value": row[4],
            "status": row[5],
            "category_name": row[6],
        }


def create_record(
    code: str, title: str, category_id: int, value: float, status: str
) -> int:
    with closing(get_connection()) as conn:
        try:
            with conn:
                cursor = conn.execute(
                    """INSERT INTO records (code, title, category_id, value, status)
                       VALUES (?, ?, ?, ?, ?)""",
                    (code, title, category_id, value, status),
                )
                return cursor.lastrowid
        except sqlite3.IntegrityError as e:
            if "FOREIGN KEY" in str(e):
                raise LookupError("Вказана категорія не існує.")
            raise ValueError("Запис із таким кодом вже існує.")


def update_record(
    record_id: int, code: str, title: str, category_id: int, value: float, status: str
) -> bool:
    with closing(get_connection()) as conn:
        try:
            with conn:
                cursor = conn.execute(
                    """UPDATE records 
                       SET code = ?, title = ?, category_id = ?, value = ?, status = ?
                       WHERE id = ?""",
                    (code, title, category_id, value, status, record_id),
                )
                return cursor.rowcount > 0
        except sqlite3.IntegrityError as e:
            if "FOREIGN KEY" in str(e):
                raise LookupError("Вказана категорія не існує.")
            raise ValueError("Конфлікт даних (можливо, дублікат коду).")


def delete_record(record_id: int) -> bool:
    with closing(get_connection()) as conn:
        try:
            with conn:
                cursor = conn.execute("DELETE FROM records WHERE id = ?", (record_id,))
                return cursor.rowcount > 0
        except sqlite3.Error:
            return False


def bulk_create_records(records_data: list[dict]) -> list[int]:
    with closing(get_connection()) as conn, conn:
        created_ids = []
        for rec in records_data:
            cursor = conn.execute(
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
            created_ids.append(cursor.lastrowid)
        return created_ids
