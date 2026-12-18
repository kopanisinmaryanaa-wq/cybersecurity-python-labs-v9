"""Завдання 2: Багаторівнева система контролю доступу."""

from shared.student import STUDENT_NAME, VARIANT_NUMBER

users = {
    "cloud_architect": {
        "role": "cloud_security",
        "clearance": 4,
        "department": "Cloud",
        "active": True,
    },
    "devops_engineer": {
        "role": "devops",
        "clearance": 3,
        "department": "DevOps",
        "active": True,
    },
    "qa_tester": {
        "role": "quality_assurance",
        "clearance": 2,
        "department": "QA",
        "active": True,
    },
    "partner_access": {
        "role": "partner",
        "clearance": 2,
        "department": "Partnership",
        "active": True,
    },
    "migrated_user": {
        "role": "migrated",
        "clearance": 1,
        "department": "Migration",
        "active": False,
    },
}

resources = [
    ("cloud_configs", 4),
    ("deployment_pipelines", 3),
    ("test_environments", 2),
    ("partner_apis", 2),
    ("infrastructure_code", 4),
    ("shared_resources", 1),
    ("container_registry", 3),
    ("secrets_vault", 4),
    ("build_artifacts", 2),
    ("public_endpoints", 1),
]

security_levels = ("Development", "Staging", "Production", "Critical Infrastructure")
blocked_users = {"migrated_user", "container_breach", "pipeline_compromise"}


def check_access(username: str, resource_name: str, resource_level: int) -> str:
    """Перевіряє доступ користувача до ресурсу."""
    if username not in users:
        return "DENY (User not found)"

    if username in blocked_users:
        return "DENY (User is blocked)"

    user_info = users[username]

    if not user_info.get("active", False):
        return "DENY (Account inactive)"

    if user_info["clearance"] >= resource_level:
        return "ALLOW"

    return "DENY (Insufficient clearance)"


def run_task2():
    """Запуск системи контролю доступу."""
    print(f"\n=== Завдання 2 | Варіант №{VARIANT_NUMBER} ({STUDENT_NAME}) ===")

    print("\n--- Список ресурсів системи ---")
    for res_name, res_level in resources:
        text_level = security_levels[res_level - 1]
        print(f"Ресурс: {res_name:<22} | Рівень: {text_level}")

    print("\n--- Результати перевірки доступу ---")
    for username in list(users.keys()) + ["unknown_user"]:
        for res_name, res_level in resources[:3]:
            result = check_access(username, res_name, res_level)
            print(f"user={username:<15} resource={res_name:<20} -> {result}")


if __name__ == "__main__":
    run_task2()
