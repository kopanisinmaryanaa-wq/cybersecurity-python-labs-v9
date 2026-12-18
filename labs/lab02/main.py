"""Головний модуль лабораторної роботи №2: команди demo та analyze."""

import os
import sys
from datetime import timedelta

# Додаємо корінь проєкту до шляху пошуку модулів (для запуску з редактора)
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "../../")))

from labs.lab02.task1 import SESSION_TIMEOUT_SEC, Admin, AuditLog, User, UserAccount
from labs.lab02.task2 import main_cli

USAGE = """Використання:
  python -m labs.lab02.main demo                  демонстрація Завдання 1
  python -m labs.lab02.main analyze [параметри]   аудит HTTP-заголовків (Завдання 2)"""


def run_demo():
    """Запускає демонстрацію об'єктно-орієнтованої моделі (Завдання 1)."""
    print("=== Демонстрація Завдання 1 (ООП у кібербезпеці розширено) ===")

    audit = AuditLog()

    user = User("analyst_mary", "mary_kopan@example.com", "Analyst")
    user.set_password("SecurePassword2026!")

    admin = Admin(
        "root_admin",
        "admin_sec@example.com",
        "Administrator",
        permissions={"ban_user", "view_logs"},
    )
    admin.set_password("SuperAdminPass999!")

    account = UserAccount(user, audit)

    print(f"\n[+] Створено користувача: {user}")
    print(f"[+] Створено адміністратора: {admin}")

    # Права адміністратора
    print("\n[+] Права адміністратора:")
    print(f"    has_permission('ban_user') -> {admin.has_permission('ban_user')}")
    admin.revoke_permission("ban_user")
    print(
        f"    після revoke_permission('ban_user') -> {admin.has_permission('ban_user')}"
    )
    admin.grant_permission("delete_logs")
    print(f"    після grant_permission('delete_logs'): {admin}")

    # Зміна email з валідацією через @property
    try:
        user.email = "new_valid_email@example.com"
        print(f"\n[+] Успішна зміна email на: {user.email}")
    except ValueError as e:
        print(f"[-] Помилка валідації email: {e}")
    try:
        user.email = "not-an-email"
    except ValueError as e:
        print(f"[+] Некоректний email відхилено: {e}")

    print("\n[+] Спроба входу з неправильним паролем:")
    print(f"    результат: {account.login('WrongPassword', '192.168.1.50')}")

    print("[+] Спроба входу з правильним паролем:")
    print(f"    результат: {account.login('SecurePassword2026!', '192.168.1.50')}")
    print(f"[+] Чи автентифікований користувач? {account.is_authenticated()}")

    # Завершення сеансу за таймаутом: зсуваємо час останньої активності в минуле
    session = account["session"]
    session.last_activity -= timedelta(seconds=SESSION_TIMEOUT_SEC + 60)
    print(
        f"[+] Після простою понад {SESSION_TIMEOUT_SEC} с автентифікований? {account.is_authenticated()}"
    )

    # Повторний вхід і вихід із системи
    account.login("SecurePassword2026!", "192.168.1.50")
    account.logout()
    print(f"[+] Після виходу, чи автентифікований? {account.is_authenticated()}")

    print("\n=== Журнал аудиту (AuditLog) ===")
    audit.show_all()


def main():
    """Розбирає команду та запускає demo або analyze."""
    command = sys.argv[1] if len(sys.argv) > 1 else ""
    if command == "demo":
        run_demo()
    elif command == "analyze":
        main_cli(sys.argv[2:])
    else:
        print(USAGE)
        sys.exit(2)


if __name__ == "__main__":
    main()
