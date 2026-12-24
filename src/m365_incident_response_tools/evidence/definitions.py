"""What a kind of evidence is: where it comes from, how it is kept, and what can be searched.

The collector, the database and the commands read these definitions, so a new kind of evidence
needs a definition in this package and an entry in ``registry.py``.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from m365_incident_response_tools.case.store import Target


@dataclass(frozen=True)
class Column:
    """A property of a record that has its own database column, for searching and lists.

    Attributes:
        name: The column's name.
        path: Where the value is in the JSON object, such as ``("location", "city")``.
        indexed: Whether searches by this column are common enough for an index.
    """

    name: str
    path: tuple[str, ...]
    indexed: bool = False

    def value(self, record: Mapping[str, Any]) -> str | int | float | None:
        """Return the column's value for a record.

        Args:
            record: The JSON object.

        Returns:
            The value, or None when the object does not have it. A list or an object is
            returned as JSON text, and a boolean as 0 or 1.
        """
        value: Any = record
        for step in self.path:
            if not isinstance(value, Mapping):
                return None
            value = value.get(step)
        if value is None or isinstance(value, float):
            return value
        if isinstance(value, int):
            return int(value)
        if isinstance(value, str):
            # JSON can hold half of a surrogate pair, which SQLite's UTF-8 text cannot.
            return value.encode("utf-8", "backslashreplace").decode("utf-8")
        return json.dumps(value)


@dataclass(frozen=True)
class EvidenceType:
    """One kind of evidence.

    Attributes:
        key: Its name in the database.
        title: Its name on the screen.
        target_type: The kind of target it is collected for, or None for the whole tenant.
        table: The table of its records. Kinds with the same records can share one.
        keep_versions: True keeps every version of a record. False keeps the newest.
        repeats: Whether it is fetched again every few minutes while the case is open.
        columns: The searchable properties.
        first_url: Returns the URL of the first page, relative to Graph's beta endpoint, for a
            target and the start of the period.
        target_column: The column that holds the target's object ID, or None for evidence of
            the whole tenant.
        single_object: Whether a response is one record, not a page of them.
        limited: Whether Microsoft's low request limit for sign-in logs applies.
        lookback: The period of the first fetch, or None when it has no period.
    """

    key: str
    title: str
    target_type: str | None
    table: str
    keep_versions: bool
    repeats: bool
    columns: tuple[Column, ...]
    first_url: Callable[[Target | None, datetime | None], str]
    target_column: str | None = None
    single_object: bool = False
    limited: bool = False
    lookback: timedelta | None = None
