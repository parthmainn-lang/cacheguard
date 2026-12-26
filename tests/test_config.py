import unittest
from unittest.mock import patch
from cacheguard.config import ai_status, model_name


class Settings(unittest.TestCase):
    @patch("cacheguard.config.SETTINGS")
    def test_precedence(self, settings):
        settings.read_text.return_value = "CACHEGUARD_MODEL=example"
        with patch.dict("os.environ", {}, clear=True):
            self.assertEqual(model_name(), "example")
            with patch.dict("os.environ", CACHEGUARD_MODEL=""):
                self.assertIn("disabled", ai_status())

    @patch.dict("os.environ", CACHEGUARD_MODEL="example")
    @patch("cacheguard.config.http.client.HTTPConnection")
    def test_status(self, client):
        response = client.return_value.getresponse.return_value
        response.status = 200
        response.read.return_value = b'{"models":[{"name":"example:latest"}]}'
        self.assertIn("model installed", ai_status())
        response.read.return_value = b'{"models":[]}'
        self.assertIn("missing", ai_status())
        client.return_value.request.side_effect = ConnectionRefusedError
        self.assertIn("unreachable", ai_status())
