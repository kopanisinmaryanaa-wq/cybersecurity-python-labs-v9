"""Очищення даних, групові зведення та числові характеристики."""

import math
import re
from datetime import datetime

import numpy as np
import pandas as pd
from scipy import stats

from labs.lab05.parsing import RAW_COLUMNS

VALID_GROUPS = {"group-1", "group-2", "group-3", "group-4"}
MISSING_MARKERS = {"", "—"}
NUMBER_PATTERN = re.compile(r"^[+-]?(?:\d+(?:[.,]\d*)?|[.,]\d+)$")
DATE_PATTERN = re.compile(r"^\d{4}-\d{2}-\d{2}$")
MIN_PAIRS = 3

# Пороги T для y за таблицею варіантів (розділ 5 методички)
THRESHOLDS = {
    1: 1000.0, 2: 20000.0, 3: 500.0, 4: 5000.0, 5: 50.0,
    6: 20000.0, 7: 24.0, 8: 500.0, 9: 15.0, 10: 20.0,
    11: 50.0, 12: 35.0, 13: 400.0, 14: 30.0, 15: 500.0,
}  # fmt: skip


class AnalysisError(ValueError):
    """Помилка обчислення: нескінченне або невизначене значення."""


def _parse_number(text: str) -> tuple[float | None, str | None]:
    """Перетворює текст на невід'ємне скінченне число; повертає (значення, причина)."""
    cleaned = text.strip()
    if not NUMBER_PATTERN.match(cleaned):
        return None, "invalid number"
    value = float(cleaned.replace(",", "."))
    if not math.isfinite(value):
        return None, "non-finite number"
    if value < 0:
        return None, "negative number"
    return value, None


def _is_real_date(text: str) -> bool:
    """Перевіряє формат YYYY-MM-DD і існування дати в календарі."""
    if not DATE_PATTERN.match(text):
        return False
    try:
        datetime.strptime(text, "%Y-%m-%d")
    except ValueError:
        return False
    return True


def _validate_row(row: pd.Series) -> tuple[float | None, float | None, str | None]:
    """Повертає (x, y, reason). Якщо reason не None, рядок непридатний."""
    if not str(row["record_id"]).strip():
        return None, None, "empty record_id"
    if not _is_real_date(str(row["observed_at"]).strip()):
        return None, None, "invalid observed_at"
    if str(row["group"]).strip() not in VALID_GROUPS:
        return None, None, "invalid group"

    x_text = str(row["x"]).strip()
    if not x_text:
        return None, None, "x is missing"
    x_value, error = _parse_number(x_text)
    if error:
        return None, None, f"x: {error}"

    y_text = str(row["y"]).strip()
    if y_text in MISSING_MARKERS:
        return x_value, None, None  # дозволений пропуск y
    y_value, error = _parse_number(y_text)
    if error:
        return None, None, f"y: {error}"
    return x_value, y_value, None


def clean_data(raw: pd.DataFrame) -> tuple[pd.DataFrame, pd.DataFrame, dict]:
    """Очищує первинну таблицю: повертає (clean, rejected, показники якості)."""
    valid_rows = []
    rejected_rows = []
    for _, row in raw.iterrows():
        x_value, y_value, reason = _validate_row(row)
        if reason is not None:
            rejected = {column: row[column] for column in RAW_COLUMNS}
            rejected["reason"] = reason
            rejected_rows.append(rejected)
            continue
        valid_rows.append(
            {
                "source_file": row["source_file"],
                "card_index": row["card_index"],
                "record_id": str(row["record_id"]).strip(),
                "observed_at": pd.to_datetime(
                    str(row["observed_at"]).strip(), format="%Y-%m-%d"
                ),
                "group": str(row["group"]).strip(),
                "x": x_value,
                "y": np.nan if y_value is None else y_value,
            }
        )

    clean_columns = [
        "source_file",
        "card_index",
        "record_id",
        "observed_at",
        "group",
        "x",
        "y",
    ]
    valid = pd.DataFrame(valid_rows, columns=clean_columns)
    clean = valid.drop_duplicates(subset="record_id", keep="first").reset_index(
        drop=True
    )
    rejected_df = pd.DataFrame(rejected_rows, columns=[*RAW_COLUMNS, "reason"])

    quality = {
        "raw_count": len(raw),
        "rejected_count": len(rejected_df),
        "duplicate_count": int(len(valid) - len(clean)),
        "clean_count": len(clean),
        "missing_y_count": int(clean["y"].isna().sum()),
    }
    if (
        quality["raw_count"]
        != quality["rejected_count"]
        + quality["duplicate_count"]
        + quality["clean_count"]
    ):
        raise AnalysisError("Порушено рівність raw = rejected + duplicate + clean")
    return clean, rejected_df, quality


def group_summary(clean: pd.DataFrame, threshold: float) -> pd.DataFrame:
    """Зведення за групами: кількість, пропуски, середнє, медіана, відбір за порогом."""
    rows = []
    for group_name, part in clean.groupby("group", sort=True):
        known = part["y"].dropna()
        rows.append(
            {
                "group": group_name,
                "rows": len(part),
                "known_y": int(known.count()),
                "missing_y": int(len(part) - known.count()),
                "mean_y": float(known.mean()) if len(known) else None,
                "median_y": float(known.median()) if len(known) else None,
                "above_count": int((known >= threshold).sum()),
            }
        )
    columns = [
        "group",
        "rows",
        "known_y",
        "missing_y",
        "mean_y",
        "median_y",
        "above_count",
    ]
    return (
        pd.DataFrame(rows, columns=columns).sort_values("group").reset_index(drop=True)
    )


def numpy_summary(clean: pd.DataFrame) -> dict:
    """Середнє та стандартне відхилення (ddof=0) усіх відомих y."""
    values = clean["y"].dropna().to_numpy(dtype=float)
    if values.size == 0:
        return {"mean_y": None, "std_y": None}
    mean_y = float(np.mean(values))
    std_y = float(np.std(values, ddof=0))
    if not (math.isfinite(mean_y) and math.isfinite(std_y)):
        raise AnalysisError("Середнє або стандартне відхилення не є скінченним числом")
    return {"mean_y": mean_y, "std_y": std_y}


def correlate(x: pd.Series, y: pd.Series) -> dict:
    """Кореляція Пірсона за повними парами зі статусом ok / insufficient_data / constant_input."""
    mask = x.notna() & y.notna()
    x_pairs = x[mask].to_numpy(dtype=float)
    y_pairs = y[mask].to_numpy(dtype=float)
    pairs = int(mask.sum())
    if pairs < MIN_PAIRS:
        return {"pairs": pairs, "r": None, "status": "insufficient_data"}
    if np.ptp(x_pairs) == 0 or np.ptp(y_pairs) == 0:
        return {"pairs": pairs, "r": None, "status": "constant_input"}
    coefficient = float(stats.pearsonr(x_pairs, y_pairs).statistic)
    if not math.isfinite(coefficient):
        raise AnalysisError("Коефіцієнт кореляції не є скінченним числом")
    return {"pairs": pairs, "r": coefficient, "status": "ok"}


def correlations(clean: pd.DataFrame) -> dict:
    """Кореляція для всього набору та окремо для кожної групи."""
    by_group = {
        str(name): correlate(part["x"], part["y"])
        for name, part in clean.groupby("group", sort=True)
    }
    return {"overall": correlate(clean["x"], clean["y"]), "by_group": by_group}


def build_summary(
    variant: int, threshold: float, quality: dict, clean: pd.DataFrame
) -> dict:
    """Збирає структуру summary.json."""
    return {
        "variant": int(variant),
        "threshold": threshold,
        "quality": quality,
        "numpy_summary": numpy_summary(clean),
        "correlation": correlations(clean),
    }
