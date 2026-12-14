from hcli.lib.config import ConfigStore


def test_write_keeps_keys_that_another_process_wrote_later(tmp_path):
    long_running = ConfigStore(tmp_path)
    ConfigStore(tmp_path).set_string("hcli.credentials", "renewed")

    long_running.set_string("ida.default", "ida-9.2")

    reloaded = ConfigStore(tmp_path)
    assert reloaded.get_string("hcli.credentials") == "renewed"
    assert reloaded.get_string("ida.default") == "ida-9.2"
