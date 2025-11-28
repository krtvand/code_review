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
    THE_SMALLEST_LENGTH_TO_SEARCH = 1024

    def __init__(self):
        super().__init__()

    def has_private_key(self, string_: str) -> bool:
        if not string_:
            return True

        if len(string_) > self.THE_SMALLEST_LENGTH_TO_SEARCH:
            if self.PRIVATE_KEY_INITIAL_SEARCH in string_:
                return True

        return False

    def hide_private_key(self, string_: str) -> str:
        if self.has_private_key(string_):
            string_ = re.sub(
                self.PRIVATE_KEY_PATTERN, self.REPLACE_PRIVATE_DATA_WITH, string_, flags=re.DOTALL
            )

            is_not_deleted = self.has_private_key(string_)

            if is_not_deleted:
                LOGGER.error('Failed to encrypt private data')
                return ""

        return string_


class LoggingFilter(SensitiveDataHandler):
    def __init__(self):
        super().__init__()

    def hide_sensitive_data(self, record):
        record.msg = self.hide_private_key(record.msg)
        if len(record.msg) == 0:
            return False

        return True


class SentrySDKLoggingFilter(SensitiveDataHandler):
    def __init__(self):
        super().__init__()
        self._filters = [self.hide_sensitive_data]


    def before_send(
            self, event, hint
    ):
        for filter_ in self._filters:
            if not filter_(event, hint):
                return None
        return event

    def hide_sensitive_data(self,
                                 event: dict,  #: Event,
                                 hint: dict  #: Hint
                                 )-> dict | None:  # -> Event | None:

        # Handle log entries
        if "logentry" in event and "message" in event["logentry"]:
            event["logentry"]["message"] = self.hide_private_key(
                event["logentry"]["message"])
            if len(event["logentry"]["message"]) == 0:
                return None

        # Handle exceptions
        if "exception" in event and "values" in event["exception"]:
            for exc in event["exception"]["values"]:
                if "value" in exc:
                    exc["value"] = self.hide_private_key(exc["value"])
                    if len(exc["value"]) == 0:
                        return None
        return event


class Sentry:
    def __init__(self, config: dict, transport = None):
        self._sdk = sentry_sdk.init(
            dsn=config['sentry_dsn'],
            attach_stacktrace=True,
            before_send=SentrySDKLoggingFilter().before_send,
            transport=transport,
        )