"""Background worker: no route serves it, so no service joins its packages."""

import six


def normalise(value):
    return six.ensure_str(value)
