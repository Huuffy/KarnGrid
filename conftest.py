"""Repo-wide pytest setup. Tests run as KARNA_ENV=test (not dev), so demo-only conveniences such as the step-up
waiver in config/rbac.toml never apply under test: the suites keep proving the real security behaviour. A test that
needs another env sets it itself (its monkeypatch runs after this one)."""
import pytest


@pytest.fixture(autouse=True)
def _karna_test_env(monkeypatch):
    from karna_common.settings import get_settings
    monkeypatch.setenv("KARNA_ENV", "test")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()
