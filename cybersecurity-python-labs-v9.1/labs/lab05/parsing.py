"""Розбір HTML-сторінок вимірювань у первинні записи."""

from bs4 import BeautifulSoup

CARD_SELECTOR = "main#measurements article.measurement"
RAW_COLUMNS = [
    "source_file",
    "card_index",
    "record_id",
    "observed_at",
    "group",
    "x",
    "y",
]


class PageStructureError(ValueError):
    """Сторінка не має очікуваного контейнера або карток."""


def _field_text(card, selector: str) -> str:
    """Повертає текст поля картки без крайніх пробілів або порожній рядок."""
    element = card.select_one(selector)
    return element.get_text(" ", strip=True) if element is not None else ""


def parse_page(html: str, source_file: str) -> list[dict]:
    """Перетворює текст HTML на список первинних записів (усі поля — рядки).

    Функція не читає файли й не аналізує числа. Якщо контейнер або картки
    відсутні, піднімає PageStructureError.
    """
    soup = BeautifulSoup(html, "html.parser")
    if soup.select_one("main#measurements") is None:
        raise PageStructureError(f"{source_file}: немає контейнера main#measurements")
    cards = soup.select(CARD_SELECTOR)
    if not cards:
        raise PageStructureError(
            f"{source_file}: у контейнері немає карток article.measurement"
        )

    records = []
    for index, card in enumerate(cards, start=1):
        time_element = card.select_one("time")
        observed_at = (
            time_element.get("datetime", "") if time_element is not None else ""
        )
        records.append(
            {
                "source_file": source_file,
                "card_index": index,
                "record_id": str(card.get("data-id", "")).strip(),
                "observed_at": str(observed_at).strip(),
                "group": _field_text(card, ".group"),
                "x": _field_text(card, ".x"),
                "y": _field_text(card, ".y"),
            }
        )
    return records
