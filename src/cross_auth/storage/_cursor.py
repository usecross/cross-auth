import base64
import json
import uuid
from dataclasses import dataclass
from datetime import datetime

from cross_auth.exceptions import InvalidCursorError

_INVALID_CURSOR = "Invalid session pagination cursor"

# The encoded payload, including JSON escaping of string IDs, is bounded in
# both directions. Applications with larger identifiers cannot use pagination.
_MAX_CURSOR_LENGTH = 4096


@dataclass(frozen=True)
class Cursor:
    order_by: str
    value: datetime
    row_id: object


def encode_cursor(order_by: str, order_value: datetime, row_id: object) -> str:
    payload = {
        "o": order_by,
        "v": order_value.isoformat(),
        "id": _serialize_cursor_id(row_id),
    }
    raw = json.dumps(payload, separators=(",", ":")).encode()
    cursor = base64.urlsafe_b64encode(raw).decode()
    if len(cursor) > _MAX_CURSOR_LENGTH:
        raise ValueError(
            f"Session pagination cursor exceeds {_MAX_CURSOR_LENGTH} encoded "
            "characters; use a shorter session ID"
        )
    return cursor


def decode_cursor(cursor: str) -> Cursor:
    if len(cursor) > _MAX_CURSOR_LENGTH:
        raise InvalidCursorError(_INVALID_CURSOR)
    try:
        raw = base64.urlsafe_b64decode(cursor.encode())
        payload = json.loads(raw)
        if not isinstance(payload, dict):
            raise InvalidCursorError(_INVALID_CURSOR)
        order_by = payload["o"]
        value = payload["v"]
        if not isinstance(order_by, str) or not isinstance(value, str):
            raise InvalidCursorError(_INVALID_CURSOR)
        return Cursor(
            order_by=order_by,
            value=datetime.fromisoformat(value),
            row_id=_deserialize_cursor_id(payload["id"]),
        )
    except InvalidCursorError:
        raise
    except (ValueError, KeyError, TypeError, RecursionError) as exc:
        raise InvalidCursorError(_INVALID_CURSOR) from exc


def _serialize_cursor_id(row_id: object) -> object:
    if isinstance(row_id, uuid.UUID):
        return {"t": "uuid", "v": str(row_id)}
    # bool is excluded explicitly: it is an int subclass but never a valid id.
    if isinstance(row_id, bool) or not isinstance(row_id, (int, str)):
        raise TypeError(
            f"Unsupported session id type for cursor pagination: "
            f"{type(row_id).__name__!r} (supported: int, str, uuid.UUID)"
        )
    return row_id


def _deserialize_cursor_id(value: object) -> object:
    match value:
        case {"t": "uuid", "v": str(raw)}:
            return uuid.UUID(raw)
        case bool():
            raise InvalidCursorError(_INVALID_CURSOR)
        case int() | str():
            return value
    raise InvalidCursorError(_INVALID_CURSOR)
