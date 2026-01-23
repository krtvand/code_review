import json
import re
import logging

import sentry_sdk

LOGGER = logging.getLogger(__name__)

class SensitiveDataHandler(logging.Filter):
    REPLACE_PRIVATE_DATA_WITH = '-----HIDDEN_DATA-----'
    PRIVATE_KEY_PATTERN = (
        r"(?P<private_key>-----BEGIN RSA PRIVATE KEY-----.*?"
        r"-----END RSA PRIVATE KEY-----)"
    )
    PRIVATE_KEY_INITIAL_SEARCH = "PRIVATE KEY-----"

    def has_private_key(self, string_):
        if not string_:
            return True

        if len(string_) > 1024:
            if self.PRIVATE_KEY_INITIAL_SEARCH in string_:
                return True

        return False

    def hide_private_key(self, string_):
        if self.has_private_key(string_):
            string_ = re.sub(
                self.PRIVATE_KEY_PATTERN, self.REPLACE_PRIVATE_DATA_WITH, string_, flags=re.DOTALL
            )

            is_not_deleted = self.has_private_key(string_)

            if is_not_deleted:
                LOGGER.error('Failed to encrypt private data')
                return ""

        return string_

    def hide_password(self, string_):
        if 'password=' in string_:
            return ''
        return string_

    def serialize_sentry_event(self, event: dict) -> str:
        return json.dumps(event)


class LoggingFilter(SensitiveDataHandler):
    def __init__(self):
        super().__init__()

    def hide_sensitive_data(self, record):
        string = record.msg
        string = self.hide_password(string)
        string = self.hide_private_key(string)
        if len(string) == 0:
            return False

        return True


class SentrySDKLoggingFilter(SensitiveDataHandler):
    def hide_sensitive_data(self,
                                 event: dict,  #: Event,
                                 hint: dict  #: Hint
                                 )-> dict | None:  # -> Event | None:
        string = self.serialize_sentry_event(event)
        string = self.hide_password(string)
        string = self.hide_private_key(string)
        if len(string) == 0:
            return None
        return event


class Sentry:
    def __init__(self, config: dict, transport = None):
        self._sdk = sentry_sdk.init(
            dsn=config['sentry_dsn'],
            attach_stacktrace=True,
            before_send=SentrySDKLoggingFilter().hide_sensitive_data,
            transport=transport,
        )