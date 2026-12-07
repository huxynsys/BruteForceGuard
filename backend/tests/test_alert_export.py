"""CSV export: correct columns and filters, auth required, formulas neutralised."""
import csv
import io

import pytest

from app.services.alert_export import COLUMNS, alerts_to_csv, safe_cell

URL = "/api/v1/alerts/export"


def _rows(response):
    return list(csv.DictReader(io.StringIO(response.text)))


@pytest.mark.parametrize("raw", ["=cmd|' /C calc'!A0", "+1+1", "-2+3", "@SUM(A1)", "\tx", "\rx"])
def test_formula_prefixes_are_neutralised(raw):
    assert safe_cell(raw) == "'" + raw


def test_plain_values_pass_through():
    assert safe_cell("root") == "root"
    assert safe_cell(None) == ""
    assert safe_cell(42) == 42
    assert safe_cell(-5) == -5  # numbers are not text, so no apostrophe


def test_header_row_and_empty_export():
    assert alerts_to_csv([]).splitlines() == [",".join(COLUMNS)]


def test_export_requires_authentication(client):
    assert client.get(URL).status_code == 401


def test_export_downloads_alerts_as_csv(client, alert_factory, reader_headers):
    alert_factory(source_ip="203.0.113.5", username="deploy")
    response = client.get(URL, headers=reader_headers)
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/csv")
    assert "attachment" in response.headers["content-disposition"]
    rows = _rows(response)
    assert len(rows) == 1
    assert rows[0]["source_ip"] == "203.0.113.5" and rows[0]["username"] == "deploy"


def test_export_neutralises_attacker_controlled_usernames(client, alert_factory, reader_headers):
    alert_factory(username="=HYPERLINK(\"http://evil\",\"x\")")
    assert _rows(client.get(URL, headers=reader_headers))[0]["username"].startswith("'=")


def test_export_applies_the_same_filters_as_the_list(client, alert_factory, reader_headers):
    alert_factory(source_ip="10.0.0.1", username="aaa")
    alert_factory(source_ip="10.0.0.2", username="bbb")
    rows = _rows(client.get(URL + "?search=bbb", headers=reader_headers))
    assert [r["username"] for r in rows] == ["bbb"]


def test_export_is_not_shadowed_by_the_alert_id_route(client, reader_headers):
    # "/export" must not be parsed as an alert id (that would be a 422).
    assert client.get(URL, headers=reader_headers).status_code == 200
