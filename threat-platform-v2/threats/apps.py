from django.apps import AppConfig


class ThreatsConfig(AppConfig):
    name = 'threats'

    def ready(self):
        from . import signals  # noqa: F401
