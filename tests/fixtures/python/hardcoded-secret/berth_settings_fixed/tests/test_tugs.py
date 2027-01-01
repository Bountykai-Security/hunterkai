from tugs.config.test import DEBUG


def test_the_test_run_is_quiet():
    assert not DEBUG
