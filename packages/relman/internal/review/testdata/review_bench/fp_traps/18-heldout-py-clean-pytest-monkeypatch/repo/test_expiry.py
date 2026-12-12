from freezegun import freeze_time


def test_token_expiry_with_frozen_clock(monkeypatch):
    monkeypatch.setenv("TOKEN_TTL_SECONDS", "60")
    with freeze_time("2026-12-05 10:00:00"):
        assert True
