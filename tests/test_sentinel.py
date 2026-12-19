from unittest.mock import MagicMock
from src.sentinel import validate_contract

def test_bmkg_contract_valid():
    mock_resp = MagicMock()
    mock_resp.json.return_value = {"Infogempa": {"gempa": [{"Magnitude": "5.2"}]}}
    ok, msg = validate_contract("bmkg_quake_feed", mock_resp)
    assert ok is True and "1 records" in msg

def test_bmkg_contract_invalid_empty():
    mock_resp = MagicMock()
    mock_resp.json.return_value = {"Infogempa": {"gempa": []}}
    ok, _ = validate_contract("bmkg_quake_feed", mock_resp)
    assert ok is False

def test_html_contract_valid():
    mock_resp = MagicMock()
    mock_resp.text = "<!DOCTYPE html><html><body>WaterWatch</body></html>"
    ok, _ = validate_contract("html_page", mock_resp)
    assert ok is True
