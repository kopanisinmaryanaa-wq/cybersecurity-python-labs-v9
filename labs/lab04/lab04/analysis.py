"""Перевірка відповіді NVD і правило варіанта (CVSS v3.1)."""

import math

VARIANT_RULES = {
    1: (7.0, "attackVector", "NETWORK"),
    2: (8.0, "attackComplexity", "LOW"),
    3: (7.0, "privilegesRequired", "NONE"),
    4: (8.0, "userInteraction", "NONE"),
    5: (7.0, "confidentialityImpact", "HIGH"),
    6: (7.0, "integrityImpact", "HIGH"),
    7: (7.0, "availabilityImpact", "HIGH"),
    8: (9.0, "scope", "CHANGED"),
    9: (5.0, "attackVector", "LOCAL"),
    10: (6.0, "privilegesRequired", "LOW"),
    11: (6.0, "userInteraction", "REQUIRED"),
    12: (6.0, "confidentialityImpact", "LOW"),
    13: (6.0, "integrityImpact", "LOW"),
    14: (6.0, "availabilityImpact", "LOW"),
    15: (8.0, "attackComplexity", "HIGH"),
}

_LEVELS = {"NONE", "LOW", "HIGH"}
ALLOWED_VALUES = {
    "attackVector": {"NETWORK", "ADJACENT_NETWORK", "LOCAL", "PHYSICAL"},
    "attackComplexity": {"LOW", "HIGH"},
    "privilegesRequired": _LEVELS,
    "userInteraction": {"NONE", "REQUIRED"},
    "scope": {"UNCHANGED", "CHANGED"},
    "confidentialityImpact": _LEVELS,
    "integrityImpact": _LEVELS,
    "availabilityImpact": _LEVELS,
}


def _require(condition: bool, message: str) -> None:
    """Піднімає ValueError, якщо умова щодо структури даних не виконана."""
    if not condition:
        raise ValueError(message)


def _optional_text(container: dict, key: str) -> str | None:
    """Повертає непорожній рядок за ключем, None, якщо ключа немає, або ValueError."""
    if key not in container:
        return None
    value = container[key]
    _require(
        isinstance(value, str) and bool(value.strip()),
        f"поле {key} має бути непорожнім рядком",
    )
    return value


def _english_description(cve: dict) -> str | None:
    if "descriptions" not in cve:
        return None
    descriptions = cve["descriptions"]
    _require(isinstance(descriptions, list), "поле descriptions має бути списком")
    chosen = None
    for item in descriptions:
        _require(isinstance(item, dict), "елемент descriptions має бути об'єктом")
        lang, value = item.get("lang"), item.get("value")
        _require(
            isinstance(lang, str) and isinstance(value, str),
            "lang і value у descriptions мають бути рядками",
        )
        if chosen is None and lang.lower() == "en" and value.strip():
            chosen = value
    return chosen


def _select_metric(cve: dict) -> dict | None:
    """Вибирає оцінку CVSS v3.1: перша Primary, інакше перша в списку."""
    if "metrics" not in cve:
        return None
    metrics = cve["metrics"]
    _require(isinstance(metrics, dict), "поле metrics має бути об'єктом")
    if "cvssMetricV31" not in metrics:
        return None
    items = metrics["cvssMetricV31"]
    _require(isinstance(items, list), "поле cvssMetricV31 має бути списком")
    if not items:
        return None
    _require(
        all(isinstance(item, dict) for item in items),
        "елементи cvssMetricV31 мають бути об'єктами",
    )
    for item in items:
        if item.get("type") == "Primary":
            return item
    return items[0]


def _validate_score(data: dict) -> float | int | None:
    if "baseScore" not in data:
        return None
    score = data["baseScore"]
    _require(
        isinstance(score, (int, float)) and not isinstance(score, bool),
        "baseScore має бути числом",
    )
    if not math.isfinite(score) or not 0 <= score <= 10:
        raise ValueError("baseScore має бути скінченним числом від 0 до 10")
    return score


def extract_record(payload: object, cve_id: str) -> dict | None:
    """Перевіряє відповідь NVD і повертає внутрішній запис або None.

    Запис: {"cve_id", "description", "vuln_status", "score", "score_source",
    "cvss_data"}. Для статусу Rejected або за відсутнього статусу оцінки не
    аналізуються: score, score_source і cvss_data дорівнюють None. Якщо оцінки
    v3.1 немає, ці три поля теж None. Інакше cvss_data — перевірений словник
    cvssData вибраної оцінки (version і vectorString уже перевірені).
    Некоректна структура даних спричиняє ValueError.
    """
    _require(isinstance(payload, dict), "відповідь має бути JSON-об'єктом")
    vulnerabilities = payload.get("vulnerabilities")
    _require(isinstance(vulnerabilities, list), "поле vulnerabilities має бути списком")
    if not vulnerabilities:
        return None
    if len(vulnerabilities) > 1:
        raise ValueError("для точного cveId очікується не більше одного запису")
    item = vulnerabilities[0]
    cve = item.get("cve") if isinstance(item, dict) else None
    _require(isinstance(cve, dict), "елемент vulnerabilities має містити об'єкт cve")
    if cve.get("id") != cve_id:
        raise ValueError("cve.id не збігається із запитаним ідентифікатором")

    record = {
        "cve_id": cve_id,
        "description": _english_description(cve),
        "vuln_status": _optional_text(cve, "vulnStatus"),
        "score": None,
        "score_source": None,
        "cvss_data": None,
    }
    if record["vuln_status"] in (None, "Rejected"):
        return record

    metric = _select_metric(cve)
    if metric is None:
        return record
    data = metric.get("cvssData")
    _require(isinstance(data, dict), "cvssData має бути об'єктом")
    version = _optional_text(data, "version")
    if version is not None and version != "3.1":
        raise ValueError("version має дорівнювати 3.1")
    _optional_text(data, "vectorString")
    record["score"] = _validate_score(data)
    record["score_source"] = _optional_text(metric, "source")
    record["cvss_data"] = data
    return record


def build_report(record: dict | None, cve_id: str, variant: int) -> dict:
    """Застосовує правило варіанта до внутрішнього запису й будує звіт."""
    valid_variant = isinstance(variant, int) and not isinstance(variant, bool)
    _require(
        valid_variant and variant in VARIANT_RULES,
        "номер варіанта має бути цілим числом від 1 до 15",
    )
    threshold, field, expected = VARIANT_RULES[variant]
    report = {
        "cve_id": cve_id,
        "variant": variant,
        "description": None,
        "vuln_status": None,
        "cvss_version": None,
        "score": None,
        "score_source": None,
        "vector": None,
        "rule": {"threshold": threshold, "field": field, "expected": expected},
        "observed": None,
        "decision": "not_found",
    }
    if record is None:
        return report

    report["description"] = record["description"]
    report["vuln_status"] = record["vuln_status"]
    if record["vuln_status"] == "Rejected":
        report["decision"] = "rejected"
        return report
    report["decision"] = "insufficient_data"
    data = record["cvss_data"]
    if record["vuln_status"] is None or data is None:
        return report

    report["cvss_version"] = data.get("version")
    report["score"] = record["score"]
    report["score_source"] = record["score_source"]
    report["vector"] = data.get("vectorString")
    if field in data:
        observed = data[field]
        _require(
            isinstance(observed, str) and observed in ALLOWED_VALUES[field],
            f"недопустиме значення поля {field}",
        )
        report["observed"] = observed
    if record["score"] is None or report["observed"] is None:
        return report

    if record["score"] >= threshold and report["observed"] == expected:
        report["decision"] = "review"
    else:
        report["decision"] = "other"
    return report
