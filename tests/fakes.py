"""In-process AWS and GitHub responses for offline collector tests."""
import os
from collections import deque
from contextlib import contextmanager
from unittest.mock import patch

from collectors.aws.client import Aws
from collectors.github.commits import Gh


class _Responses:
    def __init__(self, responses):
        self.responses = {key: deque(value) if isinstance(value, list) else value
                          for key, value in responses.items()}
        self.calls = []

    def reply(self, key, args):
        if key not in self.responses:
            raise AssertionError(f"unexpected call: {key!r} {args!r}")
        value = self.responses[key]
        if isinstance(value, deque):
            try:
                value = value.popleft()
            except IndexError:
                raise AssertionError(f"no responses left for {key!r} {args!r}") from None
        if isinstance(value, BaseException):
            raise value
        return value(*args) if callable(value) else value


class FakeAws(_Responses):
    """Key by (service, operation[, region]); callbacks take flags after the operation."""

    list = Aws.list

    def call(self, service, operation, *args, region=None):
        key = (service, operation, region)
        self.calls.append((*key, args))
        return self.reply(key if key in self.responses else key[:2], args)


class FakeGh(_Responses):
    """Key by API path; callbacks take flags after the path."""

    graphql = Gh.graphql

    def api(self, path, *args):
        self.calls.append((path, *args))
        return self.reply(path, args)


@contextmanager
def set_env(**overrides):
    """Temporarily set collector environment variables, or clear them with None."""
    with patch.dict(os.environ):
        for key, value in overrides.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = str(value)
        yield
