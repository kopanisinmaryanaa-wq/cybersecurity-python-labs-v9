"""Консольна утиліта: запис про вразливість NVD і звіт за правилом варіанта."""

import argparse
import json
import re
import sys
from pathlib import Path

import requests

from labs.lab04.analysis import build_report, extract_record
from labs.lab04.api_client import UnexpectedStatusError, fetch_response
from shared.student import VARIANT_NUMBER

CVE_PATTERN = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")


def _cve_argument(value: str) -> str:
    if not CVE_PATTERN.fullmatch(value):
        raise argparse.ArgumentTypeError("очікується формат CVE-РРРР-NNNN")
    return value


def load_response(path: str) -> object:
    """Читає локальну відповідь NVD (UTF-8 JSON) із файла."""
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _fail(message: str) -> int:
    print(f"Помилка: {message}", file=sys.stderr)
    return 1


def _get_payload(args: argparse.Namespace) -> object:
    if args.input is not None:
        return load_response(args.input)
    return fetch_response(args.cve)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Перевірка запису CVE у NVD.")
    parser.add_argument("--cve", required=True, type=_cve_argument)
    parser.add_argument("--input", help="локальний JSON-файл замість запиту до NVD")
    args = parser.parse_args(argv)

    variant = VARIANT_NUMBER
    if (
        isinstance(variant, bool)
        or not isinstance(variant, int)
        or not 1 <= variant <= 15
    ):
        print(
            "Помилка: номер варіанта має бути цілим числом від 1 до 15", file=sys.stderr
        )
        return 2

    try:
        payload = _get_payload(args)
    except requests.exceptions.Timeout:
        return _fail("перевищено таймаут очікування відповіді NVD")
    except requests.exceptions.ConnectionError:
        return _fail("не вдалося з'єднатися з NVD")
    except requests.exceptions.HTTPError as error:
        status = (
            error.response.status_code if error.response is not None else "невідомий"
        )
        return _fail(f"NVD повернув HTTP-помилку, код статусу {status}")
    except UnexpectedStatusError as error:
        return _fail(str(error))
    except requests.exceptions.JSONDecodeError:
        return _fail("відповідь NVD не є коректним JSON")
    except requests.exceptions.RequestException as error:
        return _fail(f"помилка запиту ({type(error).__name__})")
    except UnicodeDecodeError:
        return _fail("файл не є коректним UTF-8")
    except json.JSONDecodeError:
        return _fail("файл не містить коректного JSON")
    except OSError:
        return _fail("не вдалося прочитати вхідний файл")

    try:
        report = build_report(extract_record(payload, args.cve), args.cve, variant)
    except ValueError as error:
        return _fail(f"некоректні дані: {error}")

    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
