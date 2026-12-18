"""Завдання 3: Хешування, CSV-база та JSON-логування (Варіант 9: sha224, min_len: 13)."""

import csv
import datetime
import hashlib
import json
import os
import sys

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "../../")))
from shared.student import GROUP_NAME, STUDENT_NAME, VARIANT_NUMBER


class ValidationError(Exception):
    pass
 

def log_event(func):
    def wrapper(*args, **kwargs):
        username = args[0] if args else kwargs.get("username", "unknown")
        try:
            result_bool = func(*args, **kwargs)
            res_str = "success" if result_bool else "failure"
        except Exception as err:
            res_str = f"failure ({err})"
            raise
        finally:
            log_dir = os.path.join(os.path.dirname(__file__), "data")
            os.makedirs(log_dir, exist_ok=True)
            log_file = os.path.join(log_dir, "log.json")

            log_entry = {
                "event": "login",
                "user": username,
                "result": res_str,
                "timestamp": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "args": [str(a) for a in args],
                "kwargs": kwargs,
            }

            logs = []
            if os.path.exists(log_file) and os.path.getsize(log_file) > 0:
                try:
                    with open(log_file, "r", encoding="utf-8") as f:
                        logs = json.load(f)
                except (OSError, json.JSONDecodeError):
                    logs = []

            logs.append(log_entry)
            with open(log_file, "w", encoding="utf-8") as f:
                json.dump(logs, f, indent=4, ensure_ascii=False)

        return result_bool

    return wrapper


def generate_hash(password: str, salt: str = "00000") -> str:
    if not password or not salt:
        raise ValueError("Пароль або сіль не можуть бути порожніми!")
    if len(password) < 13:
        raise ValidationError("Пароль закороткий!")

    combined = password + salt
    return hashlib.sha224(combined.encode("utf-8")).hexdigest()


def create_user(username: str, password: str, salt: str) -> tuple[str, str]:
    return username, generate_hash(password, salt)


def create_users(users_list: list, salt: str):
    data_dir = os.path.join(os.path.dirname(__file__), "data")
    os.makedirs(data_dir, exist_ok=True)
    csv_path = os.path.join(data_dir, "users.csv")

    with open(csv_path, mode="w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        for user, pwd in users_list:
            try:
                u, h = create_user(user, pwd, salt)
                writer.writerow([u, h])
            except (ValueError, ValidationError) as e:
                print(f"Помилка створення користувача {user}: {e}")


def read_db() -> list[tuple[str, str]]:
    csv_path = os.path.join(os.path.dirname(__file__), "data", "users.csv")
    users_db = []
    try:
        with open(csv_path, mode="r", encoding="utf-8") as f:
            reader = csv.reader(f)
            for row in reader:
                if row:
                    users_db.append((row[0], row[1]))
    except FileNotFoundError:
        pass
    return users_db


@log_event
def login(username: str, password: str, salt: str) -> bool:
    if not username or not password:
        raise ValueError("Логін та пароль є обов'язковими!")

    users_db = read_db()
    for db_user, db_hash in users_db:
        if db_user == username:
            try:
                return generate_hash(password, salt) == db_hash
            except ValidationError:
                return False
    return False


def run_task3():
    print(
        f"=== Завдання 3 | Студент: {STUDENT_NAME} ({GROUP_NAME}), Варіант: {VARIANT_NUMBER} ==="
    )
    salt = str(VARIANT_NUMBER).zfill(5)

    users_to_register = (
        ("cloud_architect", "SuperP@ssword123"),
        ("devops_engineer", "Secure_Pass_2023!"),
        ("qa_tester_acc", "GuestPass123456"),
        ("sec_officer_9", "MyStrongPass#1"),
        ("dev_john_v9", "DevPassword999!"),
        ("test_user_v9", "Test123456789!"),
        ("manager_m_v9", "ManagerP@ss2023"),
        ("auditor_a_v9", "AuditPass_7777"),
        ("operator_1_v9", "OpPass12345678!"),
        ("short_pass_usr", "12345"),
    )

    print("\n1. Реєстрація користувачів та збереження в CSV...")
    create_users(users_to_register, salt)

    print("\n2. Зчитування бази даних з CSV:")
    db_data = read_db()
    print(f"{'Логін':<18} | {'SHA224 Хеш пароля'}")
    print("-" * 75)
    for u, h in db_data:
        print(f"{u:<18} | {h}")

    print("\n3. Тестування автентифікації:")
    res1 = login("cloud_architect", "SuperP@ssword123", salt)
    print(f"Вхід cloud_architect (правильний пароль): {res1}")
    res2 = login("cloud_architect", "WrongPassword123", salt)
    print(f"Вхід cloud_architect (неправильний пароль): {res2}")


if __name__ == "__main__":
    run_task3()
