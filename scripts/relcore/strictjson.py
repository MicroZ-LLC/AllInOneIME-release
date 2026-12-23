"""JSON parsing that refuses what json.loads lets through: duplicate keys, NaN/Infinity and invalid UTF-8."""
from __future__ import annotations

import json


class StrictJSONError(ValueError):
    pass


def _pairs(pairs: list) -> dict:
    out: dict = {}
    for key, value in pairs:
        if key in out:
            raise StrictJSONError("duplicate key")
        out[key] = value
    return out


def _constant(name: str) -> object:
    raise StrictJSONError("non-finite number %s" % name)


def loads(data: bytes | str) -> object:
    """Parse JSON text; raises StrictJSONError (a ValueError) on any of the refused shapes."""
    if isinstance(data, bytes):
        try:
            data = data.decode("utf-8")
        except UnicodeDecodeError:
            raise StrictJSONError("not UTF-8")
    try:
        return json.loads(data, object_pairs_hook=_pairs, parse_constant=_constant)
    except StrictJSONError:
        raise
    except ValueError as e:
        raise StrictJSONError("not JSON: %s" % type(e).__name__)
