import os
import subprocess
import sys
from pathlib import Path

import pytest
from packaging.version import Version

from hcli.env import ENV
from hcli.lib.update.version import BackgroundUpdateChecker
from hcli.lib.util.cache import UPDATE_CACHE_KEY
from hcli.lib.util.cache_clear import apply_clear_plan, get_clear_plan


def test_update_check_result_is_in_the_update_category_of_the_cache_root(tmp_path: Path):
    root = tmp_path / "cache"
    BackgroundUpdateChecker(root)._save_cache(Version("99.0.0"))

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
    BackgroundUpdateChecker(tmp_path)._save_cache(Version("99.0.0"))

    notice = get_update_notice_from_cache(tmp_path)

    assert notice is not None
    assert "99.0.0" in notice
    assert ENV.HCLI_VERSION in notice


@pytest.mark.parametrize("cached", [Version("0.0.1"), Version(ENV.HCLI_VERSION), None])
def test_fresh_cached_version_not_newer_gives_no_notice(tmp_path: Path, cached: Version | None):
    BackgroundUpdateChecker(tmp_path)._save_cache(cached)

    assert get_update_notice_from_cache(tmp_path) is None


def test_cached_notice_compares_the_version_that_a_wrapper_binary_sets(tmp_path: Path):
    # A wrapper binary sets HCLI_VERSION to its own version, not the hcli package version.
    script = (
        "import sys; from pathlib import Path; from packaging.version import Version; "
        "from hcli.lib.update.version import BackgroundUpdateChecker; "
        "root = Path(sys.argv[1]); BackgroundUpdateChecker(root)._save_cache(Version('0.2.0')); "
        "checker = BackgroundUpdateChecker(root); checker.start_check(); print(checker.get_result(timeout=0))"
    )
    result = subprocess.run(
        [sys.executable, "-c", script, str(tmp_path)],
        capture_output=True,
        text=True,
        check=False,
        env={**os.environ, "HCLI_VERSION": "0.1.0"},
    )

    assert result.returncode == 0, result.stderr
    assert "0.1.0" in result.stdout
    assert "0.2.0" in result.stdout
