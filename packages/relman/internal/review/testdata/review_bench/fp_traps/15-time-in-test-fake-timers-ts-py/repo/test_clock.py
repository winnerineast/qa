from freezegun import freeze_time


@freeze_time("2026-01-01")
def test_frozen_now():
    return datetime.now()
