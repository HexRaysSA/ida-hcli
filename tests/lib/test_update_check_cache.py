import json
from datetime import datetime, timezone
from pathlib import Path

import pytest
from packaging.version import Version

from hcli import __version__
from hcli.lib.update.version import BackgroundUpdateChecker
from hcli.lib.util.cache import UPDATE_CACHE_KEY
from hcli.lib.util.cache_clear import apply_clear_plan, get_clear_plan


def test_update_check_result_is_in_the_update_category_of_the_cache_root(tmp_path: Path):
    root = tmp_path / "cache"
    BackgroundUpdateChecker(root)._save_cache(Version("99.0.0"), True)

    assert (root / UPDATE_CACHE_KEY / "update_check.json").is_file()
    assert not BackgroundUpdateChecker(root).should_check()

    plan = get_clear_plan(root)
    assert [c.category.key for c in plan.categories if c.has_data] == [UPDATE_CACHE_KEY]

    apply_clear_plan(plan)
    assert BackgroundUpdateChecker(root).should_check()


def get_update_notice_from_cache(root: Path) -> str | None:
    checker = BackgroundUpdateChecker(root)
    checker.start_check()
    assert checker.check_thread is None
    return checker.get_result(timeout=0)


def test_fresh_cached_newer_version_gives_update_notice(tmp_path: Path):
    BackgroundUpdateChecker(tmp_path)._save_cache(Version("99.0.0"), True)

    notice = get_update_notice_from_cache(tmp_path)

    assert notice is not None
    assert "99.0.0" in notice
    assert __version__ in notice


@pytest.mark.parametrize("cached", [Version("0.0.1"), Version(__version__), None])
def test_fresh_cached_version_not_newer_gives_no_notice(tmp_path: Path, cached: Version | None):
    BackgroundUpdateChecker(tmp_path)._save_cache(cached, cached is not None)

    assert get_update_notice_from_cache(tmp_path) is None


def test_fresh_cache_with_invalid_version_gives_no_notice(tmp_path: Path):
    checker = BackgroundUpdateChecker(tmp_path)
    checker.cache_file.parent.mkdir(parents=True)
    checker.cache_file.write_text(
        json.dumps({"last_check": datetime.now(tz=timezone.utc).isoformat(), "latest_version": "not a version"}),
        encoding="utf-8",
    )

    assert get_update_notice_from_cache(tmp_path) is None
