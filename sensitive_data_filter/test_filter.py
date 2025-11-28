import io
import random
import string
import logging
import unittest
from unittest.mock import MagicMock

import sentry_sdk

from sensitive_data_filter.app import App
from sensitive_data_filter.filter import Sentry


class TestLoggerFilter(unittest.TestCase):

    def _clear_log_output(self):
        """Clear the logging StreamHandler"""
        self.log_output.truncate(0)
        self.log_output.seek(0)

    def setUp(self):
        self.log_output = io.StringIO()
        self.log_handler = logging.StreamHandler(self.log_output)
        logging.basicConfig(
            level=logging.DEBUG,
            handlers=[self.log_handler],
        )
        self.app = App({'sentry_dsn': 'https://34412344274048ccbfasfdgdffaf7f38d47c@1.sentry.io/1'})
        self.logger = logging.getLogger(__name__)
        self.assertEqual(self.log_output.getvalue(), "")

    def tearDown(self):
        """Clear everything after every test"""
        self._clear_log_output()
        self.assertEqual(self.log_output.getvalue(), "")

    def test_hiding_for_logs(self):
        """Check if private data hidden correctly while there is a Key"""

        private_rsa_log = f"""-----BEGIN RSA PRIVATE KEY-----
        secret_key {random_string()}
        -----END RSA PRIVATE KEY-----
        extra_info
        """

        self.logger.info(private_rsa_log)
        self.logger.info("Public log")


        logs = self.log_output.getvalue()
        self.assertIn("-----HIDDEN_DATA-----", logs)
        self.assertIn("extra_info", logs)
        self.assertIn("Public log", logs)
        self.assertNotIn("RSA PRIVATE KEY", logs)
        self.assertNotIn("EC PRIVATE KEY", logs)
        self.assertNotIn("ENCRYPTED PRIVATE KEY", logs)


class TestSentrySDKFilter(unittest.TestCase):
    def setUp(self):
        self._transport = MagicMock()
        self._sentry = Sentry(
            config={'sentry_dsn': 'https://34412344274048ccbfasfdgdffaf7f38d47c@1.sentry.io/1'},
            transport=self._transport
        )

    def test_hiding_for_sentry_sdk(self):
        """Check if private data hidden correctly in Sentry SDK before_send"""

        private_log = f"""-----BEGIN RSA PRIVATE KEY-----
        {random_string()}
        -----END RSA PRIVATE KEY-----
        extra_info
        """
        try:
            raise Exception(private_log)
        except Exception as e:
            sentry_sdk.capture_exception(e)

        event = self._transport.call_args[0][0]
        self.assertIn("-----HIDDEN_DATA-----", event['exception']['values'][0]['value'])
        self.assertIn("extra_info", event['exception']['values'][0]['value'])
        self.assertNotIn("RSA PRIVATE KEY", event['exception']['values'][0]['value'])


def random_string(length=2048):
    """Generate a random string of given length."""
    letters = string.ascii_letters + string.digits
    return ''.join(random.choice(letters) for _ in range(length))