import pytest

from labs.lab04.analysis import build_report, extract_record

CVE = "CVE-2099-10001"
VARIANT = 9  # поріг 5.0, attackVector == LOCAL


def cve_of(payload):
    return payload["vulnerabilities"][0]["cve"]


def cvss_of(payload):
    return cve_of(payload)["metrics"]["cvssMetricV31"][0]["cvssData"]


def analyse(payload, variant=VARIANT):
    return build_report(extract_record(payload, CVE), CVE, variant)


def with_rule(payload, score, vector):
    cvss_of(payload)["baseScore"] = score
    cvss_of(payload)["attackVector"] = vector
    return payload


# --- межа порогу правила варіанта 9 ---------------------------------------


@pytest.mark.parametrize(
    ("score", "vector", "expected"),
    [
        (4.9, "LOCAL", "other"),  # нижче порога
        (5.0, "LOCAL", "review"),  # рівно на порозі (межа включна)
        (5.1, "LOCAL", "review"),
        (9.8, "LOCAL", "review"),  # висока оцінка і потрібна ознака
        (9.8, "NETWORK", "other"),  # висока оцінка, але інша ознака
        (5.0, "PHYSICAL", "other"),
        (0, "LOCAL", "other"),
        (10, "LOCAL", "review"),
    ],
)
def test_variant_9_decision(sample, score, vector, expected):
    report = analyse(with_rule(sample, score, vector))
    assert report["decision"] == expected
    assert report["observed"] == vector
    assert report["rule"] == {
        "threshold": 5.0,
        "field": "attackVector",
        "expected": "LOCAL",
    }


def test_sample_gives_other_for_variants_8_to_15_and_review_for_1_to_7(sample):
    decisions = {v: analyse(sample, v)["decision"] for v in range(1, 16)}
    assert all(decisions[v] == "review" for v in range(1, 8))
    assert all(decisions[v] == "other" for v in range(8, 16))


def test_full_report_for_sample(sample):
    assert analyse(sample) == {
        "cve_id": CVE,
        "variant": 9,
        "description": "Synthetic vulnerability for offline API testing.",
        "vuln_status": "Analyzed",
        "cvss_version": "3.1",
        "score": 9.8,
        "score_source": "nvd@nist.gov",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "rule": {"threshold": 5.0, "field": "attackVector", "expected": "LOCAL"},
        "observed": "NETWORK",
        "decision": "other",
    }


# --- запис не знайдено, відхилено, бракує даних ---------------------------


def test_not_found(sample):
    sample["vulnerabilities"] = []
    report = analyse(sample)
    assert report["decision"] == "not_found"
    assert report["cve_id"] == CVE
    assert report["variant"] == VARIANT
    assert report["rule"]["field"] == "attackVector"
    for key in (
        "description",
        "vuln_status",
        "cvss_version",
        "score",
        "score_source",
        "vector",
        "observed",
    ):
        assert report[key] is None


def test_rejected_ignores_scores_even_if_high_and_invalid(sample):
    cve_of(sample)["vulnStatus"] = "Rejected"
    cve_of(sample)["metrics"] = None  # некоректне, але не аналізується
    report = analyse(sample)
    assert report["decision"] == "rejected"
    assert report["vuln_status"] == "Rejected"
    assert report["description"] == "Synthetic vulnerability for offline API testing."
    assert report["score"] is None
    assert report["observed"] is None


def test_missing_status_is_insufficient_data(sample):
    del cve_of(sample)["vulnStatus"]
    report = analyse(sample)
    assert report["decision"] == "insufficient_data"
    assert report["vuln_status"] is None
    assert report["description"] is not None
    assert report["score"] is None and report["observed"] is None


def only_v2_metrics(cve):
    cve["metrics"] = {"cvssMetricV2": [{"cvssData": {"baseScore": 9.0}}]}


@pytest.mark.parametrize(
    "mutate",
    [
        lambda cve: cve.pop("metrics"),
        lambda cve: cve["metrics"].pop("cvssMetricV31"),
        lambda cve: cve["metrics"].update(cvssMetricV31=[]),
        lambda cve: only_v2_metrics(cve),
    ],
)
def test_no_v31_score_is_insufficient_data(sample, mutate):
    mutate(cve_of(sample))
    report = analyse(sample)
    assert report["decision"] == "insufficient_data"
    assert report["score"] is None
    assert report["vuln_status"] == "Analyzed"


def test_missing_rule_field_is_insufficient_data(sample):
    del cvss_of(sample)["attackVector"]
    report = analyse(sample)
    assert report["decision"] == "insufficient_data"
    assert report["observed"] is None
    assert report["score"] == 9.8  # дані оцінки збережено


def test_missing_base_score_is_insufficient_data(sample):
    del cvss_of(sample)["baseScore"]
    assert analyse(sample)["decision"] == "insufficient_data"


# --- некоректні дані ------------------------------------------------------


@pytest.mark.parametrize("bad", [None, "LOCALLY", "local", 5, ["LOCAL"], True])
def test_invalid_rule_field_raises(sample, bad):
    cvss_of(sample)["attackVector"] = bad
    with pytest.raises(ValueError, match="attackVector"):
        analyse(sample)


@pytest.mark.parametrize(
    "bad", ["9.8", True, False, None, float("nan"), float("inf"), -0.1, 10.1, [9.8]]
)
def test_invalid_base_score_raises(sample, bad):
    cvss_of(sample)["baseScore"] = bad
    with pytest.raises(ValueError, match="baseScore"):
        extract_record(sample, CVE)


@pytest.mark.parametrize(
    "payload",
    [None, [], "text", {}, {"vulnerabilities": None}, {"vulnerabilities": {}}],
)
def test_invalid_payload_structure_raises(payload):
    with pytest.raises(ValueError):
        extract_record(payload, CVE)


def test_two_vulnerabilities_raise(sample):
    sample["vulnerabilities"].append(sample["vulnerabilities"][0])
    with pytest.raises(ValueError):
        extract_record(sample, CVE)


def test_cve_id_mismatch_raises(sample):
    with pytest.raises(ValueError, match="cve.id"):
        extract_record(sample, "CVE-2099-10002")


@pytest.mark.parametrize("item", [None, "x", {}, {"cve": None}, {"cve": []}])
def test_invalid_vulnerability_item_raises(sample, item):
    sample["vulnerabilities"] = [item]
    with pytest.raises(ValueError):
        extract_record(sample, CVE)


@pytest.mark.parametrize("status", [None, "", "  ", 5, ["Analyzed"]])
def test_invalid_status_raises(sample, status):
    cve_of(sample)["vulnStatus"] = status
    with pytest.raises(ValueError, match="vulnStatus"):
        extract_record(sample, CVE)


@pytest.mark.parametrize(
    "descriptions",
    [None, "text", {}, ["x"], [{"lang": "en"}], [{"lang": 1, "value": "x"}]],
)
def test_invalid_descriptions_raise(sample, descriptions):
    cve_of(sample)["descriptions"] = descriptions
    with pytest.raises(ValueError):
        extract_record(sample, CVE)


def test_description_selection(sample):
    cve_of(sample)["descriptions"] = [
        {"lang": "es", "value": "Descripción"},
        {"lang": "en", "value": "   "},
        {"lang": "en", "value": "First English"},
        {"lang": "en", "value": "Second English"},
    ]
    assert extract_record(sample, CVE)["description"] == "First English"
    cve_of(sample)["descriptions"] = [{"lang": "es", "value": "Descripción"}]
    assert extract_record(sample, CVE)["description"] is None
    del cve_of(sample)["descriptions"]
    assert extract_record(sample, CVE)["description"] is None


@pytest.mark.parametrize("metrics", [None, [], "x"])
def test_invalid_metrics_raise(sample, metrics):
    cve_of(sample)["metrics"] = metrics
    with pytest.raises(ValueError, match="metrics"):
        extract_record(sample, CVE)


@pytest.mark.parametrize("items", [None, {}, "x", [None], ["x"]])
def test_invalid_metric_list_raises(sample, items):
    cve_of(sample)["metrics"]["cvssMetricV31"] = items
    with pytest.raises(ValueError, match="cvssMetricV31"):
        extract_record(sample, CVE)


@pytest.mark.parametrize("data", [None, [], "x", 5])
def test_invalid_cvss_data_raises(sample, data):
    cve_of(sample)["metrics"]["cvssMetricV31"][0]["cvssData"] = data
    with pytest.raises(ValueError, match="cvssData"):
        extract_record(sample, CVE)


def test_cvss_version_must_be_31(sample):
    cvss_of(sample)["version"] = "3.0"
    with pytest.raises(ValueError, match="3.1"):
        extract_record(sample, CVE)
    del cvss_of(sample)["version"]
    assert analyse(sample)["cvss_version"] is None


@pytest.mark.parametrize("key", ["vectorString"])
@pytest.mark.parametrize("bad", [None, "", 5])
def test_invalid_vector_raises(sample, key, bad):
    cvss_of(sample)[key] = bad
    with pytest.raises(ValueError, match=key):
        extract_record(sample, CVE)


@pytest.mark.parametrize("bad", [None, "", 5])
def test_invalid_source_raises(sample, bad):
    cve_of(sample)["metrics"]["cvssMetricV31"][0]["source"] = bad
    with pytest.raises(ValueError, match="source"):
        extract_record(sample, CVE)


@pytest.mark.parametrize("variant", [0, 16, -1, "9", None, 9.0, True])
def test_invalid_variant_raises(sample, variant):
    with pytest.raises(ValueError, match="варіанта"):
        build_report(extract_record(sample, CVE), CVE, variant)


# --- вибір оцінки: Primary має пріоритет -----------------------------------


def two_metrics(sample, first_type, second_type):
    metric = sample["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][0]
    first = {**metric, "type": first_type, "source": "first@example.test"}
    first["cvssData"] = {
        **metric["cvssData"],
        "baseScore": 4.0,
        "attackVector": "LOCAL",
    }
    second = {**metric, "type": second_type, "source": "second@example.test"}
    second["cvssData"] = {
        **metric["cvssData"],
        "baseScore": 8.0,
        "attackVector": "LOCAL",
    }
    cve_of(sample)["metrics"]["cvssMetricV31"] = [first, second]
    return sample


def test_primary_wins_over_earlier_secondary(sample):
    report = analyse(two_metrics(sample, "Secondary", "Primary"))
    assert report["score"] == 8.0
    assert report["score_source"] == "second@example.test"
    assert report["decision"] == "review"


def test_first_metric_chosen_without_primary(sample):
    report = analyse(two_metrics(sample, "Secondary", "Secondary"))
    assert report["score"] == 4.0
    assert report["score_source"] == "first@example.test"
    assert report["decision"] == "other"


def test_only_selected_metric_is_validated(sample):
    two_metrics(sample, "Secondary", "Primary")
    cve_of(sample)["metrics"]["cvssMetricV31"][0]["cvssData"]["baseScore"] = "bad"
    assert analyse(sample)["score"] == 8.0


def test_extract_record_does_not_mutate_payload(sample):
    import copy

    before = copy.deepcopy(sample)
    analyse(sample)
    assert sample == before
