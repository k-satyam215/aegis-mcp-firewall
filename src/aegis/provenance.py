"""Provenance store: remembers untrusted data and matches it in tool arguments.

Honest limit: matching is an approximation. Paraphrased or summarised data is
NOT detected; such arguments stay UNKNOWN (never silently trusted).
"""
from __future__ import annotations
import base64, binascii, re, urllib.parse
from dataclasses import dataclass

TRUSTED, USER, UNTRUSTED, UNKNOWN = "trusted", "user", "untrusted", "unknown"
MIN_FRAGMENT = 8  # shorter fragments cause false matches
MAX_ITEMS = 10_000
MAX_TEXT_CHARS = 1_000_000


@dataclass(frozen=True)
class Record:
    source: str
    label: str


def _norm(s: str) -> str:
    return re.sub(r"\s+", " ", s).strip().casefold()


def _variants(s: str):
    """Yield the string plus cheap decodings (url-encoding, base64)."""
    yield _norm(s)
    unq = urllib.parse.unquote(s)
    if unq != s:
        yield _norm(unq)
    for tok in re.findall(r"[A-Za-z0-9+/=]{16,}", s):
        try:
            dec = base64.b64decode(tok + "=" * (-len(tok) % 4), validate=False)
            yield _norm(dec.decode("utf-8", "ignore"))
        except (binascii.Error, ValueError):
            pass


def _strings(obj):
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for v in obj.values():
            yield from _strings(v)
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            yield from _strings(v)
    elif obj is not None:
        yield str(obj)


class ProvenanceStore:
    """One store per (tenant, session). Never shared across sessions."""

    def __init__(self):
        self._items: list[tuple[str, Record]] = []
        self._overflowed = False

    def register(self, value: str, source: str, label: str = UNTRUSTED):
        """Remember data. Long values are also indexed by lines/sentences."""
        if not isinstance(value, str):
            value = str(value)
        if len(value) > MAX_TEXT_CHARS:
            self._overflowed = True
            value = value[:MAX_TEXT_CHARS]
        rec = Record(source, label)
        parts = [value] + re.split(r"[\n.;]+", value)
        for p in parts:
            n = _norm(p)
            if len(n) >= MIN_FRAGMENT:
                if len(self._items) >= MAX_ITEMS:
                    # Losing provenance must never silently convert it to trusted.
                    self._overflowed = True
                    break
                self._items.append((n, rec))

    def match(self, arguments) -> set[Record]:
        found: set[Record] = set()
        for s in _strings(arguments):
            for v in _variants(s):
                for frag, rec in self._items:
                    if len(v) >= MIN_FRAGMENT and (frag in v or v in frag):
                        found.add(rec)
        return found

    def labels_for(self, arguments) -> tuple[str, ...]:
        recs = self.match(arguments)
        labels = {r.label for r in recs}
        if self._overflowed:
            labels.add(UNTRUSTED)
        return tuple(sorted(labels)) or (UNKNOWN,)
