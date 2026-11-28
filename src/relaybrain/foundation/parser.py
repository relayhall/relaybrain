"""The parser of the default store's ingest pipeline (default store N5; design section 8.3, RB-7 scope).

One built-in parser, `relaybrain-text/1`, for the text the built-in sources produce (RelayHall Reports and Tasks render to
markdown). It does not transform the text: the parsed text IS the original's UTF-8 decoding, so a chunk's byte offsets
address the persisted original directly (chunks.stage validates them against the CAS object's length). Anything else is
refused by name before any write, so a source cannot push bytes the store cannot index:

- media_type     not text/markdown or text/plain (charset utf-8 or none)
- size           more than the head's byte cap (0003: 16 MiB)
- encoding       not strict UTF-8
- nul            a NUL character (lexical.cas_text refuses it on the read side too)

Pure: no I/O, no clock, no network. Richer formats (PDF, DOCX, images) are the document door's digester (DD-3/DD-4),
which writes derived text that this parser then reads like any other text head.
"""
from dataclasses import dataclass

PARSER_SPEC = 'relaybrain-text/1'
MAX_BYTES = 16777216            # rb_publication.heads.byte_length CHECK (0003)
MEDIA_TYPES = ('text/markdown', 'text/plain')


class ParseRefused(ValueError):
    """The payload is not text this parser accepts; `reason` names the predicate."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class Parsed:
    media_type: str
    data: bytes
    text: str
    spec: str = PARSER_SPEC


def media_type_of(value: object) -> str:
    """The canonical media type: one of MEDIA_TYPES, with no parameter or exactly charset=utf-8."""
    if not isinstance(value, str) or len(value) > 128:
        raise ParseRefused('media_type')
    parts = [p.strip() for p in value.split(';')]
    base = parts[0].lower()
    if base not in MEDIA_TYPES:
        raise ParseRefused('media_type')
    for parameter in parts[1:]:
        if parameter.lower().replace(' ', '') not in ('charset=utf-8', 'charset="utf-8"'):
            raise ParseRefused('media_type')
    return base


def parse(media_type: object, data: object) -> Parsed:
    """The text of `data`, refused by name (ParseRefused.reason) unless it is UTF-8 text within the head cap."""
    base = media_type_of(media_type)
    if not isinstance(data, (bytes, bytearray)):
        raise ParseRefused('payload')
    data = bytes(data)
    if len(data) > MAX_BYTES:
        raise ParseRefused('size')
    try:
        text = data.decode('utf-8', 'strict')
    except UnicodeDecodeError:
        raise ParseRefused('encoding') from None
    if '\x00' in text:
        raise ParseRefused('nul')
    return Parsed(base, data, text)
