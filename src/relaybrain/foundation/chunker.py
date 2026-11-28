"""The chunker of the default store's ingest pipeline (default store N5; design section 8.3, RB-7 scope).

`relaybrain-chunker/1` cuts a parsed text (foundation/parser.py) into ordered, non-overlapping byte ranges of the
original, the shape chunks.stage validates (ordinals from 0, contiguous; start >= 0; end > start; end <= the original's
length; no overlap). Deterministic: the same bytes always give the same chunks, so a replay writes the same rows and a
generation with the same parser and chunker specs can copy another's chunk rows (reembedding.seed_chunks).

How it cuts (all sizes in bytes of the original):
- blocks: runs of non-blank lines; a blank line ends a block, except inside a fenced code block (``` or ~~~); a markdown
  heading line (# .. ######) is a block of its own and starts a new chunk, carrying the heading into it;
- packing: consecutive blocks join one chunk while it stays within TARGET; a block alone above MAX is split at the last
  line break before MAX, else the last space or tab, else at MAX moved back to a UTF-8 character boundary;
- a chunk that is only whitespace is dropped (nothing to index or embed); the bytes between chunks are blank lines.

Identity: `content_hash` is the sha256 of the chunk's bytes, the reuse input of a vector artifact (F:77: the text that is
embedded, nothing else); `context_hash` binds the parser and chunker specs and the heading path the chunk sits under, so
the same paragraph under another heading or another chunker is another context. Pure: no I/O, no clock, no network.
"""
import hashlib
import re
from dataclasses import dataclass

from .parser import Parsed

CHUNKER_SPEC = 'relaybrain-chunker/1'
TARGET = 1200
MAX = 2000
CONTEXT_PREFIX = b'relaybrain/chunk-context/1\x00'

HEADING = re.compile(rb'^ {0,3}(#{1,6})[ \t]+(.*?)[ \t#]*$')
FENCE = re.compile(rb'^ {0,3}(```|~~~)')
BLANK = re.compile(rb'^[ \t]*$')


@dataclass(frozen=True)
class Chunk:
    ordinal: int
    start: int
    end: int
    text: str
    content_hash: str
    context_hash: str

    def row(self) -> dict:
        """The shape chunks.stage takes."""
        return {'ordinal': self.ordinal, 'content_hash': self.content_hash, 'context_hash': self.context_hash,
                'offsets': {'start': self.start, 'end': self.end}}


def _lines(data: bytes):
    """(start, end) of every line without its newline."""
    position = 0
    while position < len(data):
        newline = data.find(b'\n', position)
        if newline < 0:
            yield position, len(data)
            return
        yield position, newline
        position = newline + 1


def _blocks(data: bytes):
    """(start, end, heading) of every block; heading is (level, text) for a heading line, else None."""
    out = []
    start = end = None
    fence = None
    for line_start, line_end in _lines(data):
        line = data[line_start:line_end].rstrip(b'\r')
        if fence is None:
            heading = HEADING.match(line)
            if heading is not None:
                if start is not None:
                    out.append((start, end, None))
                    start = None
                out.append((line_start, line_end, (len(heading.group(1)), heading.group(2).decode('utf-8', 'replace'))))
                continue
            if BLANK.match(line):
                if start is not None:
                    out.append((start, end, None))
                    start = None
                continue
        opened = FENCE.match(line)
        if opened is not None:
            fence = None if fence == opened.group(1) else (fence or opened.group(1))
        if start is None:
            start = line_start
        end = line_end
    if start is not None:
        out.append((start, end, None))
    return out


def _boundary(data: bytes, position: int) -> int:
    """`position` moved back to the start of a UTF-8 character."""
    while position > 0 and (data[position] & 0xC0) == 0x80:
        position -= 1
    return position


def _split(data: bytes, start: int, end: int):
    """Pieces of one oversize block, each at most MAX bytes, at a line break, a blank or a character boundary."""
    while end - start > MAX:
        limit = start + MAX
        cut = -1
        for floor in (start + MAX // 2, start + 1):      # prefer a cut that keeps the piece at least half full
            cut = data.rfind(b'\n', floor, limit)
            if cut < floor:
                cut = max(data.rfind(b' ', floor, limit), data.rfind(b'\t', floor, limit))
            if cut >= floor:
                break
        if cut <= start:
            cut = _boundary(data, limit)
            if cut <= start:
                cut = limit
        yield start, cut
        start = cut
    yield start, end


def context_hash(parser_spec: str, path: tuple) -> str:
    """The chunk's context: the parser and chunker specs and the heading path it sits under."""
    return hashlib.sha256(CONTEXT_PREFIX + '\x00'.join((parser_spec, CHUNKER_SPEC) + tuple(path)).encode('utf-8')).hexdigest()


def chunk(parsed: Parsed) -> tuple:
    """The chunks of a parsed text, in order (ordinals 0..n-1)."""
    if not isinstance(parsed, Parsed):
        raise ValueError('a Parsed text is required')
    data = parsed.data
    ranges = []            # (start, end, heading path at the start)
    path = []
    current = None         # [start, end, path, has_body]
    for start, end, heading in _blocks(data):
        if heading is not None:
            if current is not None:
                ranges.append(current)
            level, title = heading
            del path[level - 1:]
            path.extend([''] * (level - 1 - len(path)))
            path.append(title)
            current = [start, end, tuple(path), False]
            continue
        if end - start > MAX:
            if current is not None and current[3]:
                ranges.append(current)
                current = None
            if current is not None:              # a heading alone heads the first piece: split from the heading
                start, current = current[0], None
            for piece_start, piece_end in _split(data, start, end):
                ranges.append([piece_start, piece_end, tuple(path), True])
            continue
        if current is None:
            current = [start, end, tuple(path), True]
        elif end - current[0] <= TARGET or (not current[3] and end - current[0] <= MAX):
            current[1], current[3] = end, True
        else:
            ranges.append(current)
            current = [start, end, tuple(path), True]
    if current is not None:
        ranges.append(current)
    out = []
    for start, end, where, _ in ranges:
        piece = data[start:end]
        if not piece.strip():
            continue
        out.append(Chunk(len(out), start, end, piece.decode('utf-8'), hashlib.sha256(piece).hexdigest(),
                         context_hash(parsed.spec, where)))
    return tuple(out)
