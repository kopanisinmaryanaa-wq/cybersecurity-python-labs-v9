# Лабораторна робота №4 (варіант 9)

Консольна утиліта: запис про вразливість із NVD CVE API 2.0, перевірка відповіді,
правило варіанта 9 (CVSS v3.1: `baseScore >= 5.0` і `attackVector == LOCAL`).

## Встановлення

```
pip install -r requirements.txt
```

Python 3.12 або новіший; усі команди — з кореня репозиторію.

## Запуск

Локальний режим (без мережі):

```
python -m labs.lab04.main --cve CVE-2099-10001 --input labs/lab04/data/nvd_sample.json
```

Запит до NVD (необов'язковий ключ — у змінній середовища `NVD_API_KEY`):

```
python -m labs.lab04.main --cve CVE-2021-44228
```

Номер варіанта береться з `shared/student.py`. Код завершення: `0` — звіт сформовано
(включно зі станами `not_found`, `rejected`, `insufficient_data`), `1` — помилка
отримання, читання чи перевірки даних, `2` — неправильні аргументи або номер варіанта.

## Формат звіту

JSON-об'єкт із ключами `cve_id`, `variant`, `description`, `vuln_status`,
`cvss_version`, `score`, `score_source`, `vector`, `rule`, `observed`, `decision`.
Стани `decision`: `not_found`, `rejected`, `insufficient_data`, `review`, `other`.

## Перевірка

```
python -m pytest labs/lab04/tests -q
ruff check labs/lab04
ruff format --check labs/lab04
```
