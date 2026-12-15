from hcli.lib.config import ConfigStore


def test_write_keeps_keys_that_another_process_wrote_later(tmp_path):
    long_running = ConfigStore(tmp_path)
    ConfigStore(tmp_path).set_string("hcli.credentials", "renewed")

    long_running.set_string("hcli.login.email", "user@example.com")

    reloaded = ConfigStore(tmp_path)
    assert reloaded.get_string("hcli.credentials") == "renewed"
    assert reloaded.get_string("hcli.login.email") == "user@example.com"


def test_write_keeps_loaded_keys_when_config_is_unreadable(tmp_path):
    store = ConfigStore(tmp_path)
    store.set_string("hcli.credentials", "secret")
    (tmp_path / "config.json").write_text("{not json")

    store.set_string("hcli.login.email", "user@example.com")

    reloaded = ConfigStore(tmp_path)
    assert reloaded.get_string("hcli.credentials") == "secret"
    assert reloaded.get_string("hcli.login.email") == "user@example.com"


def test_write_does_not_restore_deleted_config(tmp_path):
    store = ConfigStore(tmp_path)
    store.set_string("hcli.credentials", "secret")
    (tmp_path / "config.json").unlink()

    store.set_string("hcli.login.email", "user@example.com")

    reloaded = ConfigStore(tmp_path)
    assert reloaded.get_string("hcli.credentials") == ""
    assert reloaded.get_string("hcli.login.email") == "user@example.com"
