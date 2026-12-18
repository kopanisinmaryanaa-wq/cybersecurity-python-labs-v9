import hashlib
import hmac
import os
import re
from dataclasses import dataclass
from datetime import UTC, datetime

SESSION_TIMEOUT_SEC = 900
PBKDF2_ITERATIONS = 100_000


class User:
    """Клас, що описує базового користувача системи."""

    def __init__(self, username: str, email: str, role: str, active: bool = True):
        self.username = username
        self.email = email  # Використовує setter через @property
        self.role = role
        self.active = active
        self.__password_hash = b""
        self.__password_salt = b""

    @property
    def email(self) -> str:
        """Повертає email користувача."""
        return self.__email

    @email.setter
    def email(self, value: str):
        """Встановлює та валідує email за заданим форматом."""
        pattern = r"^[a-zA-Z][a-zA-Z0-9_.]{2,63}@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$"
        if not re.match(pattern, value):
            raise ValueError(f"Невірний формат email: {value}")
        self.__email = value

    def set_password(self, password: str):
        """Встановлює безпечний хеш пароля з використанням PBKDF2 та випадкової солі."""
        if not password:
            raise ValueError("Пароль не може бути порожнім.")
        self.__password_salt = os.urandom(16)
        self.__password_hash = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), self.__password_salt, PBKDF2_ITERATIONS
        )

    def check_password(self, password: str) -> bool:
        """Перевіряє правильність введеного пароля за допомогою безпечного порівняння."""
        if not self.__password_hash or not self.__password_salt:
            return False
        test_hash = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), self.__password_salt, PBKDF2_ITERATIONS
        )
        return hmac.compare_digest(test_hash, self.__password_hash)

    def deactivate(self):
        """Деактивує обліковий запис."""
        self.active = False

    def __str__(self) -> str:
        return f"User(username='{self.username}', role='{self.role}', active={self.active})"


class Admin(User):
    """Клас адміністратора, який успадковує User та додає управління правами."""

    def __init__(
        self,
        username: str,
        email: str,
        role: str,
        active: bool = True,
        permissions=None,
    ):
        super().__init__(username, email, role, active)
        self.permissions = set(permissions) if permissions is not None else set()

    def grant_permission(self, permission: str):
        """Додає право доступу."""
        self.permissions.add(permission)

    def revoke_permission(self, permission: str):
        """Відкликає право доступу."""
        self.permissions.discard(permission)

    def has_permission(self, permission: str) -> bool:
        """Перевіряє наявність конкретного права."""
        return permission in self.permissions

    def __str__(self) -> str:
        perms = ", ".join(sorted(self.permissions))
        return f"Admin(username='{self.username}', role='{self.role}', permissions=[{perms}])"


class Session:
    """Клас для управління сеансом користувача."""

    def __init__(self, ip: str):
        self.ip = ip
        self.login_time = datetime.now(UTC)
        self.last_activity = self.login_time

    def touch(self):
        """Оновлює час останньої активності сеансу."""
        self.last_activity = datetime.now(UTC)

    def is_active(self, timeout_sec: int) -> bool:
        """Перевіряє, чи не минув таймаут сеансу."""
        if timeout_sec <= 0:
            raise ValueError("Таймаут має бути додатним числом.")
        now = datetime.now(UTC)
        elapsed = (now - self.last_activity).total_seconds()
        return elapsed <= timeout_sec


@dataclass
class AuditLogEntry:
    """Клас даних для представлення окремого запису в аудиті."""

    timestamp: datetime
    username: str
    action: str


class AuditLog:
    """Клас для ведення журналу аудиту подій безпеки."""

    def __init__(self):
        self.logs: list[AuditLogEntry] = []

    def add_log(self, username: str, action: str):
        """Додає новий запис до журналу в UTC."""
        entry = AuditLogEntry(
            timestamp=datetime.now(UTC), username=username, action=action
        )
        self.logs.append(entry)

    def show_all(self):
        """Виводить усі записи журналу на екран."""
        for log in self.logs:
            print(
                f"[{log.timestamp.strftime('%Y-%m-%d %H:%M:%S UTC')}] User: {log.username} -> Action: {log.action}"
            )


class UserAccount:
    """Композитний клас, що об'єднує User, Session та AuditLog."""

    def __init__(self, user: User, audit_log: AuditLog):
        self._user = user
        self._audit_log = audit_log
        self._session: Session | None = None

    def login(self, password: str, ip: str) -> bool:
        """Виконує автентифікацію та створює сеанс у разі успіху."""
        if not self._user.active:
            self._audit_log.add_log(self._user.username, "login_failure_inactive")
            return False

        if self._user.check_password(password):
            self._session = Session(ip)
            self._audit_log.add_log(self._user.username, "login_success")
            return True
        else:
            self._audit_log.add_log(self._user.username, "login_failure_wrong_password")
            return False

    def is_authenticated(self) -> bool:
        """Перевіряє, чи активний поточний сеанс користувача."""
        if self._session is None:
            return False
        try:
            if self._session.is_active(SESSION_TIMEOUT_SEC):
                self._session.touch()
                return True
        except ValueError:
            pass
        return False

    def logout(self):
        """Завершує поточний сеанс."""
        if self._session:
            self._audit_log.add_log(self._user.username, "logout")
            self._session = None

    def __getitem__(self, key: str):
        """Спеціальний метод для доступу до атрибутів через квадратні дужки."""
        if key == "user":
            return self._user
        elif key == "session":
            return self._session
        raise KeyError(f"Невідомий ключ: {key}")

    def __setitem__(self, key: str, value):
        """Спеціальний метод для зміни дозволених атрибутів."""
        if key == "user":
            if not isinstance(value, User):
                raise TypeError("Значення має бути екземпляром класу User.")
            self._user = value
        else:
            raise KeyError(f"Зміна ключа '{key}' заборонена або невідома.")
