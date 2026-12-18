import json
from pathlib import Path
from unittest.mock import Mock

import pytest
import requests

from labs.lab04 import main
from labs.lab04.api_client import UnexpectedStatusError

CVE = "CVE-2099-10001"
SAMPLE = str(Path(__file__).resolve().parent.parent / "data" / "nvd_sample.json")


def run(argv, capsys):
    code = main.main(argv)
    out, err = capsys.readouterr()
    return code, out, err


def forbid_network(monkeypatch):
    forbidden = Mock(side_effect=AssertionError("мережевий виклик у локальному режимі"))
    monkeypatch.setattr(main, "fetch_response", forbidden)
    return forbidden


# --- локальний режим ------------------------------------------------------


def test_local_run_prints_single_json_and_does_not_use_network(monkeypatch, capsys):
    forbidden = forbid_network(monkeypatch)
    code, out, err = run(["--cve", CVE, "--input", SAMPLE], capsys)
    assert code == 0
    assert err == ""
    report = json.loads(out)
    assert report["cve_id"] == CVE
    assert report["variant"] == 9
    assert report["decision"] == "other"
    forbidden.assert_not_called()


def test_output_keeps_unicode(tmp_path, monkeypatch, capsys):
    payload = json.loads(Path(SAMPLE).read_text(encoding="utf-8"))
    payload["vulnerabilities"][0]["cve"]["descriptions"][0]["value"] = "Опис «тест»"
    path = tmp_path / "ua.json"
    path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    code, out, _ = run(["--cve", CVE, "--input", str(path)], capsys)
    assert code == 0
    assert "Опис «тест»" in out


def test_not_found_exit_code_is_zero(tmp_path, capsys):
    path = tmp_path / "empty.json"
    path.write_text('{"vulnerabilities": []}', encoding="utf-8")
    code, out, _ = run(["--cve", "CVE-2099-99999", "--input", str(path)], capsys)
    assert code == 0
    assert json.loads(out)["decision"] == "not_found"


def test_insufficient_data_exit_code_is_zero(tmp_path, capsys):
    payload = json.loads(Path(SAMPLE).read_text(encoding="utf-8"))
    del payload["vulnerabilities"][0]["cve"]["vulnStatus"]
    path = tmp_path / "nostatus.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    code, out, _ = run(["--cve", CVE, "--input", str(path)], capsys)
    assert code == 0
    assert json.loads(out)["decision"] == "insufficient_data"


def test_local_review_for_other_variant(monkeypatch, capsys):
    monkeypatch.setattr(main, "VARIANT_NUMBER", 1)
    code, out, _ = run(["--cve", CVE, "--input", SAMPLE], capsys)
    assert code == 0
    assert json.loads(out)["decision"] == "review"


# --- помилки читання й даних (код 1) -------------------------------------


def test_missing_file(tmp_path, capsys):
    code, out, err = run(["--cve", CVE, "--input", str(tmp_path / "none.json")], capsys)
    assert code == 1
    assert out == ""
    assert "Помилка" in err
    assert "Traceback" not in err


def test_invalid_json_file(tmp_path, capsys):
    path = tmp_path / "bad.json"
    path.write_text("{broken", encoding="utf-8")
    code, out, err = run(["--cve", CVE, "--input", str(path)], capsys)
    assert (code, out) == (1, "")
    assert "JSON" in err


def test_non_utf8_file(tmp_path, capsys):
    path = tmp_path / "cp1251.json"
    path.write_bytes('{"a": "тест"}'.encode("cp1251"))
    code, out, err = run(["--cve", CVE, "--input", str(path)], capsys)
    assert (code, out) == (1, "")
    assert "UTF-8" in err


def test_directory_as_input(tmp_path, capsys):
    code, out, _ = run(["--cve", CVE, "--input", str(tmp_path)], capsys)
    assert (code, out) == (1, "")


def test_invalid_data_structure(tmp_path, capsys):
    path = tmp_path / "list.json"
    path.write_text("[]", encoding="utf-8")
    code, out, err = run(["--cve", CVE, "--input", str(path)], capsys)
    assert (code, out) == (1, "")
    assert "некоректні дані" in err


def test_cve_mismatch_with_file(capsys):
    code, out, _ = run(["--cve", "CVE-2099-10002", "--input", SAMPLE], capsys)
    assert (code, out) == (1, "")


# --- аргументи й номер варіанта (код 2) ----------------------------------


@pytest.mark.parametrize(
    "argv",
    [
        [],
        ["--input", SAMPLE],
        ["--cve", "cve-2099-10001"],
        ["--cve", "CVE-99-10001"],
        ["--cve", "CVE-2099-123"],
        ["--cve", "CVE-2099-10001x"],
        ["--cve", "CVE-2099-10001\n"],
    ],
)
def test_invalid_arguments_exit_2(argv, capsys):
    with pytest.raises(SystemExit) as info:
        main.main(argv)
    assert info.value.code == 2
    assert capsys.readouterr().err


@pytest.mark.parametrize("variant", [0, 16, True, "9", None, 9.0])
def test_invalid_variant_number_exit_2(monkeypatch, capsys, variant):
    monkeypatch.setattr(main, "VARIANT_NUMBER", variant)
    code, out, err = run(["--cve", CVE, "--input", SAMPLE], capsys)
    assert (code, out) == (2, "")
    assert "варіанта" in err


# --- мережевий режим із підміною fetch_response -------------------------


def test_network_mode_uses_fetch_response(monkeypatch, capsys):
    payload = json.loads(Path(SAMPLE).read_text(encoding="utf-8"))
    fake_fetch = Mock(return_value=payload)
    monkeypatch.setattr(main, "fetch_response", fake_fetch)
    code, out, _ = run(["--cve", CVE], capsys)
    assert code == 0
    fake_fetch.assert_called_once_with(CVE)
    assert json.loads(out)["decision"] == "other"


def http_error(status):
    response = Mock(spec=requests.Response)
    response.status_code = status
    return requests.exceptions.HTTPError("secret body", response=response)


@pytest.mark.parametrize(
    ("error", "expected"),
    [
        (requests.exceptions.ConnectTimeout("x"), "таймаут"),
        (requests.exceptions.ReadTimeout("x"), "таймаут"),
        (requests.exceptions.ConnectionError("x"), "з'єднатися"),
        (http_error(404), "404"),
        (http_error(503), "503"),
        (UnexpectedStatusError(302), "302"),
        (requests.exceptions.JSONDecodeError("Invalid JSON", "{", 1), "JSON"),
        (requests.exceptions.TooManyRedirects("x"), "TooManyRedirects"),
    ],
)
def test_network_errors_give_exit_1_and_message(monkeypatch, capsys, error, expected):
    monkeypatch.setattr(main, "fetch_response", Mock(side_effect=error))
    code, out, err = run(["--cve", CVE], capsys)
    assert (code, out) == (1, "")
    assert expected in err
    assert "Traceback" not in err


def test_http_404_is_error_not_empty_result(monkeypatch, capsys):
    monkeypatch.setattr(main, "fetch_response", Mock(side_effect=http_error(404)))
    code, out, _ = run(["--cve", CVE], capsys)
    assert code == 1
    assert "not_found" not in out


def test_secrets_and_error_bodies_are_not_printed(monkeypatch, capsys):
    monkeypatch.setenv("NVD_API_KEY", "fake-test-key")
    error = requests.exceptions.ConnectionError("apiKey=fake-test-key body=leaked")
    monkeypatch.setattr(main, "fetch_response", Mock(side_effect=error))
    _, out, err = run(["--cve", CVE], capsys)
    for text in (out, err):
        assert "fake-test-key" not in text
        assert "leaked" not in text
        assert "secret body" not in text


def test_http_error_secret_body_not_printed(monkeypatch, capsys):
    monkeypatch.setattr(main, "fetch_response", Mock(side_effect=http_error(500)))
    _, _, err = run(["--cve", CVE], capsys)
    assert "secret body" not in err


# --- load_response -------------------------------------------------------


def test_load_response_reads_utf8(tmp_path):
    path = tmp_path / "a.json"
    path.write_text('{"k": "значення"}', encoding="utf-8")
    assert main.load_response(str(path)) == {"k": "значення"}
