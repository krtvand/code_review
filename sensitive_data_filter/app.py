import logging


from sensitive_data_filter.filter import LoggingFilter, Sentry

log = logging.getLogger(__name__)

class App:
    def __init__(self, config):
        for handler in logging.getLogger().handlers:
            handler.addFilter(LoggingFilter().hide_sensitive_data)

        self.sentry = Sentry(config=config)

    def divide(self, a, b):
        try:
            return a / b
        except ZeroDivisionError:
            log.exception('Division by zero error')
            return -1

