import random
 
from shared.student import STUDENT_NAME, VARIANT_NUMBER
 
passwords = [
    "Digital@F0r3nsics",
    "plain",
    "Encrypt10n@Key",
    "member",
    "Security@Audit2023",
    "regular",
    "Hack3r@D3fense",
    "ordinary",
    "Threat@Intel",
    "usual",
]
 
criteria = {
    "min_length": 8,
    "require_digits": True,
    "require_upper": True,
    "require_special": True,
}
 
forbidden_passwords = {"plain", "member", "regular", "ordinary", "usual", "user"}
 
 
def evaluate_password(password: str, all_passwords: list) -> str:
    """Оцінює рівень надійності пароля за заданими критеріями."""
    min_len = criteria["min_length"]
 
    # Перевірка на заборонений пароль
    if password in forbidden_passwords or len(password) < min_len:
        return "Заборонений"
 
    has_digit = any(c.isdigit() for c in password)
    has_upper = any(c.isupper() for c in password)
    has_lower = any(c.islower() for c in password)
    has_special = any(not c.isalnum() for c in password)
 
    all_criteria_met = has_digit and has_upper and has_special and has_lower
    any_criterion_met = has_digit or has_upper or has_special or has_lower
 
    is_unique = all_passwords.count(password) == 1
 
    if all_criteria_met:
        if len(password) >= (min_len + 4) and is_unique:
            return "Дуже сильний"
        elif len(password) < (min_len + 4):
            return "Сильний"
        return "Середній"
    elif any_criterion_met:
        return "Слабкий"
 
    return "Слабкий"
 
 
def run_task1():
    """Запуск аналізатора паролів."""
    print(f"=== Завдання 1 | Варіант №{VARIANT_NUMBER} ({STUDENT_NAME}) ===")
 
    # Штучно дублюємо 3 випадкові паролі в кінець списку
    random_indices = random.sample(range(len(passwords)), 3)
    working_passwords = passwords.copy()
    for idx in random_indices:
        working_passwords.append(passwords[idx])
 
    print("\n{:<25} | {:<15}".format("Пароль", "Оцінка надійності"))
    print("-" * 43)
 
    for pwd in working_passwords:
        rating = evaluate_password(pwd, working_passwords)
        print(f"{pwd:<25} | {rating:<15}")
 
 
if __name__ == "__main__":
    run_task1()


