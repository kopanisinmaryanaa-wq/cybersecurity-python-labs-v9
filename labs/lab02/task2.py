"""Завдання 2 (варіант 9): аудитор безпеки HTTP-заголовків відповідей."""

import argparse
import csv
import json
import logging
import re
from pathlib import Path

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger(__name__)

DATA_DIR = Path(__file__).resolve().parent / "data"
DEFAULT_HEADERS_FILE = DATA_DIR / "data_v09" / "headers.json"
DEFAULT_OUTPUT_CSV = DATA_DIR / "headers_audit.csv"

CRITICAL_HEADERS = [
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
]
MIN_HSTS_MAX_AGE = 31_536_000
MISSING_PENALTY = 15
LEAK_PENALTY = 10


def hsts_is_weak(value: str) -> bool:
    """Повертає True, якщо HSTS не має max-age або він коротший за рік."""
    match = re.search(r"max-age=(\d+)", value, re.IGNORECASE)
    return match is None or int(match.group(1)) < MIN_HSTS_MAX_AGE


def audit_headers(headers_file: Path, output_csv: Path, strict: bool = False):
    """Зчитує JSON з HTTP-заголовками, аналізує їх та формує звіт у CSV."""
    if not headers_file.exists():
        logger.error(f"Файл не знайдено: {headers_file}")
        return

    logger.info(f"Auditing HTTP response headers from {headers_file}...")

    try:
        with open(headers_file, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, json.JSONDecodeError) as e:
        logger.error(f"Помилка читання JSON файлу: {e}")
        return

    results = []
    leak_alerts = []

    print(
        f"\nTarget Resource{' ' * 16} Security Score   Status   Missing Security Headers"
    )
    print("-" * 80)

    for item in data:
        url = item.get("url", "unknown")
        headers = item.get("headers", {})

        missing = [header for header in CRITICAL_HEADERS if header not in headers]
        hsts = headers.get("Strict-Transport-Security")
        if strict and hsts is not None and hsts_is_weak(hsts):
            missing.append("Strict-Transport-Security (weak max-age)")

        score = max(100 - len(missing) * MISSING_PENALTY, 0)

        server_val = headers.get("Server", "")
        x_powered_by = headers.get("X-Powered-By", "")

        if server_val and re.search(
            r"(\d+\.\d+|Ubuntu|Debian|Apache|nginx)", server_val, re.IGNORECASE
        ):
            leak_alerts.append(f"[LEAK] {url} leaks version in 'Server': {server_val}")
            score -= LEAK_PENALTY

        if x_powered_by and re.search(
            r"(\d+\.\d+|PHP|ASP\.NET)", x_powered_by, re.IGNORECASE
        ):
            leak_alerts.append(
                f"[LEAK] {url} leaks tech stack in 'X-Powered-By': {x_powered_by}"
            )
            score -= LEAK_PENALTY

        score = max(score, 0)

        if score >= 90:
            status, grade = "PASS", "A+"
        elif score >= 60:
            status, grade = "WARN", "C"
        else:
            status, grade = "FAIL", "F"

        missing_str = ", ".join(missing) if missing else "None"
        print(f"{url:<30} {score}/100 ({grade})     {status:<8} {missing_str}")
        if missing:
            logger.warning(f"[MISSING] {url} lacks security headers: {missing_str}")

        results.append(
            {
                "url": url,
                "score": score,
                "status": status,
                "missing_headers": missing_str,
            }
        )

    print("\n=== Server Software Leak Alerts ===")
    for alert in leak_alerts:
        print(alert)
        logger.warning(alert)

    output_csv.parent.mkdir(parents=True, exist_ok=True)
    try:
        with open(output_csv, "w", newline="", encoding="utf-8") as csvfile:
            writer = csv.DictWriter(
                csvfile, fieldnames=["url", "score", "status", "missing_headers"]
            )
            writer.writeheader()
            writer.writerows(results)
        logger.info(f"Header audit report generated at {output_csv}")
    except OSError as e:
        logger.error(f"Помилка збереження CSV звіту: {e}")


def main_cli(argv: list[str] | None = None):
    """Розбирає аргументи командного рядка та запускає аудит заголовків."""
    parser = argparse.ArgumentParser(
        description="Аудитор безпеки HTTP-заголовків відповідей"
    )
    parser.add_argument(
        "--headers-file",
        type=Path,
        default=DEFAULT_HEADERS_FILE,
        help="Шлях до JSON файлу з заголовками",
    )
    parser.add_argument(
        "--output-csv",
        type=Path,
        default=DEFAULT_OUTPUT_CSV,
        help="Шлях для збереження результатів у CSV",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Суворий режим: HSTS із max-age менше одного року вважається слабким",
    )
    parser.add_argument(
        "--log-level",
        type=str,
        default="INFO",
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
        help="Рівень логування",
    )

    args = parser.parse_args(argv)
    logging.getLogger().setLevel(getattr(logging, args.log_level))
    audit_headers(args.headers_file, args.output_csv, args.strict)


if __name__ == "__main__":
    main_cli()
