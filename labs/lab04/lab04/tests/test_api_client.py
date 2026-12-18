from unittest.mock import Mock

import pytest
import requests

from labs.lab04 import api_client

CVE = "CVE-2099-10001"
PAYLOAD = {"startIndex": 0, "totalResults": 0, "vulnerabilities": []}


def make_response(status=200, payload=None):
    response = Mock(spec=requests.Response)
    response.status_code = status
    response.json.return_value = PAYLOAD if payload is None else payload
    return response


def patch_get(monkeypatch, response=None, side_effect=None):
    fake_get = Mock(return_value=response, side_effect=side_effect)
    monkeypatch.setattr(api_client.requests, "get", fake_get)
    return fake_get


def test_build_headers_without_key():
    assert api_client.build_headers() == {"Accept": "application/json"}


@pytest.mark.parametrize("value", ["", "   ", "\t\n"])
def test_blank_key_is_treated_as_absent(monkeypatch, value):
    monkeypatch.setenv("NVD_API_KEY", value)
    assert api_client.build_headers() == {"Accept": "application/json"}


def test_key_is_read_at_call_time_and_stripped(monkeypatch):
    assert "apiKey" not in api_client.build_headers()
    monkeypatch.setenv("NVD_API_KEY", "  fake-test-key  ")
    assert api_client.build_headers() == {
        "Accept": "application/json",
        "apiKey": "fake-test-key",
    }


def test_fetch_uses_expected_request(monkeypatch):
    response = make_response()
    fake_get = patch_get(monkeypatch, response)

    assert api_client.fetch_response(CVE) == PAYLOAD
    fake_get.assert_called_once_with(
        "https://services.nvd.nist.gov/rest/json/cves/2.0",
        params={"cveId": CVE},
        headers={"Accept": "application/json"},
        timeout=(3.05, 10),
        allow_redirects=False,
    )
    response.raise_for_status.assert_called_once_with()


def test_fetch_sends_key_in_header_not_in_url(monkeypatch):
    monkeypatch.setenv("NVD_API_KEY", "fake-test-key")
    fake_get = patch_get(monkeypatch, make_response())
    api_client.fetch_response(CVE)
    kwargs = fake_get.call_args.kwargs
    assert kwargs["headers"]["apiKey"] == "fake-test-key"
    assert "fake-test-key" not in str(kwargs["params"])
    assert "fake-test-key" not in fake_get.call_args.args[0]


@pytest.mark.parametrize(
    "error",
    [
        requests.exceptions.ConnectTimeout("t"),
        requests.exceptions.ReadTimeout("t"),
        requests.exceptions.ConnectionError("c"),
    ],
)
def test_network_errors_propagate(monkeypatch, error):
    patch_get(monkeypatch, side_effect=error)
    with pytest.raises(type(error)):
        api_client.fetch_response(CVE)


def test_http_error_propagates_and_body_is_not_read(monkeypatch):
    response = make_response(status=500)
    response.raise_for_status.side_effect = requests.exceptions.HTTPError(
        "500", response=response
    )
    patch_get(monkeypatch, response)
    with pytest.raises(requests.exceptions.HTTPError):
        api_client.fetch_response(CVE)
    response.json.assert_not_called()


def test_invalid_json_propagates(monkeypatch):
    response = make_response()
    response.json.side_effect = requests.exceptions.JSONDecodeError(
        "Invalid JSON", "{", 1
    )
    patch_get(monkeypatch, response)
    with pytest.raises(requests.exceptions.JSONDecodeError):
        api_client.fetch_response(CVE)


@pytest.mark.parametrize("status", [201, 204, 302])
def test_non_200_success_status_is_rejected(monkeypatch, status):
    response = make_response(status=status)
    patch_get(monkeypatch, response)
    with pytest.raises(api_client.UnexpectedStatusError) as info:
        api_client.fetch_response(CVE)
    assert info.value.status_code == status
    response.json.assert_not_called()


def test_conftest_blocks_real_requests():
    with pytest.raises(AttributeError):
        requests.get("https://example.test")
