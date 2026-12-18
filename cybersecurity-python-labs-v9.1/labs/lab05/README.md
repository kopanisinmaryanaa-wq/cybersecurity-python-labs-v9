# Лабораторна робота №5 — HTML → аналітичний звіт

Варіант 9. Сфера: погода, одиниця спостереження — добове спостереження станції.
`x` — кількість опадів, мм; `y` — швидкість вітру, м/с; поріг `T = 15` (до відбору потрапляють записи з `y >= 15`).

## Встановлення
```bash
python -m venv .venv
.venv\Scripts\activate        # Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt   # beautifulsoup4, numpy, pandas, scipy, pytest, ruff
```

## Структура
```
labs/lab05/
├── main.py       # аргументи та послідовність виконання
├── parsing.py    # HTML → первинні записи (parse_page)
├── analysis.py   # очищення, зведення, NumPy, кореляція
├── data/variant_09/page_1.html, page_2.html
├── results/      # створюється після успішного запуску
└── tests/test_pipeline.py
```

## Запуск (з кореня репозиторію)
```bash
python -m labs.lab05.main --input-dir labs/lab05/data/variant_09 --output-dir labs/lab05/results/run_01
```
Каталог результатів має бути новим або порожнім: інакше запуск завершується без перезапису.

## Вихідні файли
| Файл | Зміст |
|---|---|
| `clean.csv` | очищені записи (`observed_at` у форматі YYYY-MM-DD, пропущений `y` — порожня комірка) |
| `rejected.csv` | відхилені рядки з колонкою `reason` |
| `group_summary.csv` | rows, known_y, missing_y, mean_y, median_y, above_count за групами |
| `summary.json` | варіант, поріг, показники якості, середнє та σ (ddof=0), кореляції |

## Перевірки
```bash
python -m pytest labs/lab05/tests -q
ruff check labs/lab05
ruff format --check labs/lab05
```
