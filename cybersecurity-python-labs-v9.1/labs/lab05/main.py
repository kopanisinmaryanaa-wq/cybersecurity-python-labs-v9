"""Аргументи командного рядка та послідовність виконання лабораторної роботи №5."""

import argparse
import json
import sys
from pathlib import Path

import pandas as pd

from labs.lab05.analysis import (
    THRESHOLDS,
    AnalysisError,
    build_summary,
    clean_data,
    group_summary,
)
from labs.lab05.parsing import RAW_COLUMNS, PageStructureError, parse_page
from shared.student import VARIANT_NUMBER

PAGE_FILES = ("page_1.html", "page_2.html")
OUTPUT_FILES = ("clean.csv", "rejected.csv", "group_summary.csv", "summary.json")


class RunError(Exception):
    """Очікувана помилка запуску з поясненням для користувача."""


def read_pages(input_dir: Path) -> pd.DataFrame:
    """Читає page_1.html і page_2.html та об'єднує їхні записи в одну таблицю."""
    records: list[dict] = []
    for name in PAGE_FILES:
        path = input_dir / name
        try:
            html = path.read_text(encoding="utf-8")
        except FileNotFoundError:
            raise RunError(f"Файл не знайдено: {path}") from None
        except UnicodeDecodeError:
            raise RunError(f"Файл не є коректним UTF-8: {path}") from None
        except OSError as error:
            raise RunError(f"Не вдалося прочитати {path}: {error.strerror}") from None
        try:
            records.extend(parse_page(html, name))
        except PageStructureError as error:
            raise RunError(f"Неправильна структура сторінки: {error}") from None
    return pd.DataFrame(records, columns=RAW_COLUMNS)


def check_output_dir(output_dir: Path) -> None:
    """Забороняє запуск у непорожній каталог, щоб не перезаписати результати."""
    if output_dir.exists() and (not output_dir.is_dir() or any(output_dir.iterdir())):
        raise RunError(
            f"Каталог результатів не порожній, перезапис заборонено: {output_dir}"
        )


def write_outputs(output_dir: Path, clean, rejected, summary_table, summary) -> None:
    """Записує чотири файли результатів у UTF-8."""
    try:
        output_dir.mkdir(parents=True, exist_ok=True)
        clean.to_csv(
            output_dir / "clean.csv",
            index=False,
            encoding="utf-8",
            date_format="%Y-%m-%d",
        )
        rejected.to_csv(output_dir / "rejected.csv", index=False, encoding="utf-8")
        summary_table.to_csv(
            output_dir / "group_summary.csv", index=False, encoding="utf-8"
        )
        text = json.dumps(summary, ensure_ascii=False, indent=2, allow_nan=False)
        (output_dir / "summary.json").write_text(text + "\n", encoding="utf-8")
    except OSError as error:
        raise RunError(
            f"Не вдалося записати результати ({error.strerror}); результат неповний: {output_dir}"
        ) from None


def run(input_dir: Path, output_dir: Path) -> dict:
    """Виконує повний конвеєр і повертає summary."""
    threshold = THRESHOLDS[VARIANT_NUMBER]
    check_output_dir(output_dir)
    raw = read_pages(input_dir)
    clean, rejected, quality = clean_data(raw)
    if quality["clean_count"] == 0:
        raise RunError("Після очищення не залишилося придатних рядків")
    summary_table = group_summary(clean, threshold)
    summary = build_summary(VARIANT_NUMBER, threshold, quality, clean)
    write_outputs(output_dir, clean, rejected, summary_table, summary)
    return {"summary": summary, "group_summary": summary_table}


def build_parser() -> argparse.ArgumentParser:
    """Створює парсер аргументів командного рядка."""
    parser = argparse.ArgumentParser(
        description="Лабораторна робота №5: HTML → аналітичний звіт"
    )
    parser.add_argument(
        "--input-dir",
        type=Path,
        required=True,
        help="Каталог із page_1.html та page_2.html",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        required=True,
        help="Новий або порожній каталог результатів",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """Точка входу: повертає код завершення (0 — успіх)."""
    args = build_parser().parse_args(argv)
    try:
        result = run(args.input_dir, args.output_dir)
    except (RunError, AnalysisError) as error:
        print(f"Помилка: {error}", file=sys.stderr)
        return 1
    summary = result["summary"]
    table = result["group_summary"]
    best = table["above_count"].max()
    top = table[table["above_count"] == best]["group"].tolist() if best > 0 else []
    quality = summary["quality"]
    print(
        f"Готово: {quality['raw_count']} карток, чистих {quality['clean_count']}, "
        f"відхилено {quality['rejected_count']}, дублікатів {quality['duplicate_count']}."
    )
    if top:
        print(
            f"Поріг T = {summary['threshold']}; найбільше записів із y >= T у групах: {', '.join(top)}."
        )
    else:
        print(f"Поріг T = {summary['threshold']}; жоден запис не досяг порога.")
    print(f"Результати збережено в {args.output_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
