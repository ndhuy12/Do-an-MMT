"""Kiểm thử kiểm tra/chuẩn hóa chính sách (không cần FastAPI)."""
import pytest

pytest.importorskip("sqlalchemy")

from app import services  # noqa: E402


def good():
    return services.default_policy_body()


def test_default_valid():
    b = services.validate_policy_body(good())
    assert len(b["schedule"]) == 7 and all(len(r) == 48 for r in b["schedule"])


@pytest.mark.parametrize("mutate", [
    lambda b: b.update(schedule=["1" * 48] * 6),
    lambda b: b.update(schedule=["1" * 47] * 7),
    lambda b: b.update(schedule=["2" * 48] * 7),
    lambda b: b.update(quota_min=[1441] * 7),
    lambda b: b.update(quota_min=[10] * 6),
    lambda b: b["categories"].update(games="maybe"),
    lambda b: b["categories"].pop("social"),
    lambda b: b.update(blocked_domains=["not a domain!"]),
    lambda b: b.update(blocked_apps=[{"name": "x.exe", "sha256": "zz"}]),
])
def test_invalid_rejected(mutate):
    b = good()
    mutate(b)
    with pytest.raises(ValueError):
        services.validate_policy_body(b)


def test_domain_normalised_and_deduped():
    b = good()
    b["blocked_domains"] = ["*.Example.COM", "example.com.", "  ", "tiktok.com"]
    assert services.validate_policy_body(b)["blocked_domains"] == ["example.com", "tiktok.com"]
