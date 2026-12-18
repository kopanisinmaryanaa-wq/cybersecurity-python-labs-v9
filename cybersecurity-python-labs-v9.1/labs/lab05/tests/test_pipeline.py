"""Автоматизовані перевірки конвеєра лабораторної роботи №5 (без зовнішніх ресурсів)."""

import json

import numpy as np
import pandas as pd
import pytest

from labs.lab05 import main as lab_main
from labs.lab05.analysis import (
    AnalysisError,
    build_summary,
    clean_data,
    correlate,
    group_summary,
    numpy_summary,
)
from labs.lab05.parsing import RAW_COLUMNS, PageStructureError, parse_page

CARD = (
    '<article class="measurement" data-id="{id}"><h2>Observation <span>1</span></h2>'
    '<time datetime="{date}">Date: {date}</time><span class="group"> {group} </span>'
    '<span class="x"> {x} </span><span class="y"> {y} </span></article>'
)


def make_html(cards: list[str], outside: str = "") -> str:
    """Збирає сторінку з контейнером main#measurements та зайвим вмістом поза ним."""
    body = "".join(cards)
    return f"<html><body><p>Службовий текст 999</p>{outside}<main id='measurements'>{body}</main></body></html>"


def card(id="V09-001", date="2026-10-19", group="group-1", x="0", y="50,00") -> str:
    return CARD.format(id=id, date=date, group=group, x=x, y=y)


def raw_frame(cards: list[str]) -> pd.DataFrame:
    return pd.DataFrame(
        parse_page(make_html(cards), "page_1.html"), columns=RAW_COLUMNS
    )


def test_parse_card_inside_container_and_skip_outside():
    outside = card(id="OUT-1")  # article поза контейнером
    records = parse_page(make_html([card()], outside=outside), "page_1.html")
    assert len(records) == 1
    assert records[0]["record_id"] == "V09-001"
    assert records[0]["observed_at"] == "2026-10-19"
    assert records[0]["group"] == "group-1"
    assert records[0]["x"] == "0"
    assert records[0]["y"] == "50,00"
    assert records[0]["card_index"] == 1


def test_parse_page_without_container_raises():
    with pytest.raises(PageStructureError):
        parse_page("<html><body><p>немає</p></body></html>", "page_1.html")


def test_clean_decimal_comma_and_missing_y_and_bad_y():
    raw = raw_frame(
        [
            card(id="A", x="1,5", y="12,5"),
            card(id="B", x="2", y="—"),
            card(id="C", x="3", y=""),
            card(id="D", x="4", y="abc"),
        ]
    )
    clean, rejected, quality = clean_data(raw)
    assert clean.loc[clean["record_id"] == "A", "y"].iloc[0] == pytest.approx(12.5)
    assert clean.loc[clean["record_id"] == "A", "x"].iloc[0] == pytest.approx(1.5)
    assert clean["y"].isna().sum() == 2  # B і C збережено з пропуском
    assert rejected["record_id"].tolist() == ["D"]
    assert rejected["reason"].iloc[0] != ""
    assert quality == {
        "raw_count": 4,
        "rejected_count": 1,
        "duplicate_count": 0,
        "clean_count": 3,
        "missing_y_count": 2,
    }


@pytest.mark.parametrize(
    ("kwargs", "reason"),
    [
        ({"id": "  "}, "empty record_id"),
        ({"date": "2026-02-30"}, "invalid observed_at"),
        ({"date": "19.10.2026"}, "invalid observed_at"),
        ({"group": "group-9"}, "invalid group"),
        ({"x": ""}, "x is missing"),
        ({"x": "-1"}, "x: negative number"),
        ({"y": "-3"}, "y: negative number"),
        ({"y": "nan"}, "y: invalid number"),
        ({"y": "inf"}, "y: invalid number"),
    ],
)
def test_invalid_rows_are_rejected(kwargs, reason):
    clean, rejected, quality = clean_data(raw_frame([card(**kwargs)]))
    assert clean.empty
    assert rejected["reason"].iloc[0] == reason
    assert quality["rejected_count"] == 1


def test_zero_is_known_value_not_missing():
    clean, _, quality = clean_data(raw_frame([card(x="0", y="0")]))
    assert clean["y"].iloc[0] == 0
    assert quality["missing_y_count"] == 0


def test_duplicate_ids_keep_first_and_count_separately():
    raw = raw_frame([card(id="A", y="10"), card(id="A", y="99"), card(id="B", y="5")])
    clean, rejected, quality = clean_data(raw)
    assert clean["record_id"].tolist() == ["A", "B"]
    assert clean["y"].tolist() == [10.0, 5.0]
    assert quality["duplicate_count"] == 1
    assert quality["rejected_count"] == 0
    assert (
        quality["raw_count"]
        == 3
        == (
            quality["rejected_count"]
            + quality["duplicate_count"]
            + quality["clean_count"]
        )
    )
    assert rejected.empty


def test_control_example_section_6_2():
    clean = pd.DataFrame(
        {"group": ["group-1"] * 3, "x": [1.0, 2.0, 3.0], "y": [10.0, np.nan, 30.0]}
    )
    table = group_summary(clean, threshold=30)
    row = table.iloc[0]
    assert (row["rows"], row["known_y"], row["missing_y"]) == (3, 2, 1)
    assert row["mean_y"] == pytest.approx(20.0)
    assert row["median_y"] == pytest.approx(20.0)
    assert row["above_count"] == 1  # y = 30 досягає порога на межі
    stats_y = numpy_summary(clean)
    assert stats_y["mean_y"] == pytest.approx(20.0)
    assert stats_y["std_y"] == pytest.approx(10.0)
    quality = {
        "raw_count": 3,
        "rejected_count": 0,
        "duplicate_count": 0,
        "clean_count": 3,
        "missing_y_count": 1,
    }
    summary = build_summary(1, 30, quality, clean)
    assert summary["correlation"]["overall"] == {
        "pairs": 2,
        "r": None,
        "status": "insufficient_data",
    }
    assert (
        summary["correlation"]["by_group"]["group-1"]["status"] == "insufficient_data"
    )
    json.dumps(summary, allow_nan=False)  # у JSON немає NaN


def test_perfect_negative_correlation():
    result = correlate(pd.Series([1.0, 2.0, 3.0]), pd.Series([3.0, 2.0, 1.0]))
    assert result["status"] == "ok"
    assert result["pairs"] == 3
    assert result["r"] == pytest.approx(-1.0)


def test_constant_column_gives_constant_input():
    result = correlate(pd.Series([2.0, 2.0, 2.0, 2.0]), pd.Series([1.0, 2.0, 3.0, 4.0]))
    assert result == {"pairs": 4, "r": None, "status": "constant_input"}


def test_pairs_use_one_mask():
    x = pd.Series([1.0, 2.0, 3.0, 4.0])
    y = pd.Series([1.0, np.nan, 3.0, 4.0])
    assert correlate(x, y)["pairs"] == 3


def test_all_y_missing_gives_null_statistics():
    clean = pd.DataFrame(
        {"group": ["group-1"] * 3, "x": [1.0, 2.0, 3.0], "y": [np.nan] * 3}
    )
    assert numpy_summary(clean) == {"mean_y": None, "std_y": None}
    table = group_summary(clean, threshold=15)
    assert pd.isna(table["mean_y"].iloc[0])
    assert table["above_count"].iloc[0] == 0
    assert correlate(clean["x"], clean["y"])["status"] == "insufficient_data"


def test_non_finite_statistics_raise():
    clean = pd.DataFrame({"group": ["group-1"], "x": [1.0], "y": [float("inf")]})
    with pytest.raises(AnalysisError):
        numpy_summary(clean)


def write_pages(directory, cards_1, cards_2):
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "page_1.html").write_text(make_html(cards_1), encoding="utf-8")
    (directory / "page_2.html").write_text(make_html(cards_2), encoding="utf-8")


def test_full_run_creates_four_files(tmp_path):
    cards_1 = [
        card(id=f"A{i}", group="group-1", x=str(i), y=str(i * 3)) for i in range(1, 5)
    ]
    cards_2 = [
        card(id="A1", group="group-1", x="1", y="3"),
        card(id="Z", group="group-2", x="2", y="—"),
    ]
    write_pages(tmp_path / "in", cards_1, cards_2)
    out = tmp_path / "out" / "run_01"
    assert (
        lab_main.main(["--input-dir", str(tmp_path / "in"), "--output-dir", str(out)])
        == 0
    )
    assert sorted(path.name for path in out.iterdir()) == sorted(lab_main.OUTPUT_FILES)
    summary = json.loads((out / "summary.json").read_text(encoding="utf-8"))
    assert summary["variant"] == 9
    assert summary["threshold"] == 15
    assert summary["quality"]["duplicate_count"] == 1
    assert summary["quality"]["raw_count"] == 6


def test_non_empty_output_dir_is_not_overwritten(tmp_path):
    write_pages(tmp_path / "in", [card()], [card(id="B")])
    out = tmp_path / "out"
    out.mkdir()
    (out / "old.txt").write_text("keep", encoding="utf-8")
    assert (
        lab_main.main(["--input-dir", str(tmp_path / "in"), "--output-dir", str(out)])
        == 1
    )
    assert [path.name for path in out.iterdir()] == ["old.txt"]


def test_missing_input_file_returns_nonzero(tmp_path):
    (tmp_path / "in").mkdir()
    assert (
        lab_main.main(
            ["--input-dir", str(tmp_path / "in"), "--output-dir", str(tmp_path / "out")]
        )
        == 1
    )
    assert not (tmp_path / "out").exists()


def test_no_valid_rows_returns_nonzero(tmp_path):
    write_pages(tmp_path / "in", [card(group="group-9")], [card(id="B", y="abc")])
    assert (
        lab_main.main(
            ["--input-dir", str(tmp_path / "in"), "--output-dir", str(tmp_path / "out")]
        )
        == 1
    )
    assert not (tmp_path / "out").exists()
