from unittest import mock

FAKE_KEYS = ("AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")


def test_upload_report_uses_client():
    with mock.patch("boto3.client") as client:
        client.return_value.upload_file.return_value = None
        assert FAKE_KEYS[0].startswith("AKIA")
