# Лабораторна робота №2 — Розробка консольних утиліт для задач кібербезпеки

Варіант 9: аудитор безпеки HTTP-заголовків відповідей.

## Встановлення
```bash
python -m venv .venv
.venv\Scripts\activate        # Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
```

## Структура
```
labs/lab02/
├── main.py      # команди demo та analyze
├── task1.py     # User, Admin, Session, AuditLog, UserAccount
├── task2.py     # аудитор HTTP-заголовків
└── data/
    └── data_v09/
        └── headers.json   # вхідний файл варіанта 9
```
Вхідний файл: `data/data_v09/headers.json` (JSON-масив об'єктів `url` + `headers`).

## Запуск (з кореня репозиторію)
```bash
python -m labs.lab02.main demo
python -m labs.lab02.main analyze
python -m labs.lab02.main analyze --strict --output-csv labs/lab02/data/headers_audit.csv
python -m labs.lab02.main analyze --headers-file labs/lab02/data/data_v09/headers.json --log-level DEBUG
```

## Параметри analyze
| Параметр | Опис |
|---|---|
| `--headers-file` | JSON із заголовками (типово `data/data_v09/headers.json`) |
| `--output-csv` | CSV-звіт (типово `data/headers_audit.csv`) |
| `--strict` | HSTS із `max-age` менше року вважається слабким |
| `--log-level` | DEBUG, INFO, WARNING, ERROR (типово INFO) |

## Поведінка при помилках
Якщо вхідний файл не знайдено або JSON некоректний, утиліта пише повідомлення рівня ERROR і завершується без трасування. Каталог для CSV створюється автоматично. Команда без `demo` або `analyze` виводить підказку й завершується з кодом 2.

## Перевірка стилю
```bash
ruff check .
ruff format --check .
```
