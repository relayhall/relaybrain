"""The clock-domain check of the Solo-Compose profile (D1 §3.1(b) as amended by A1).

A Linux time namespace offsets exactly two clocks, CLOCK_MONOTONIC and CLOCK_BOOTTIME, and nothing else
(time_namespaces(7)). Docker Engine 29.5 and later give every container a private time namespace with zero offsets,
whose clocks are the host's. So two processes share one monotonic domain when they run on the same kernel boot and
each of them is in a namespace with zero offsets; namespace inodes are not compared.

A process proves its OWN domain is the host's when
  * its /proc/<pid>/ns/time link equals its ns/time_for_children link: /proc/<pid>/timens_offsets shows the
    for-children namespace, so the offsets read describe the process's own clocks only when the two are one; and
  * /proc/<pid>/timens_offsets parses, split on whitespace as the kernel prints it (padded, `%-10s %10lld %9ld`), to
    exactly two lines, `monotonic 0 0` then `boottime 0 0`. Any other line, field, value or a parse error refuses.
Kernels without time namespaces (no ns/time) refuse. A non-zero offset is refused, never translated.
"""
import os
from .clock_collector import ClockUnavailable

MAX_OFFSETS_BYTES = 256
EXPECTED = (("monotonic", "0", "0"), ("boottime", "0", "0"))


class ClockDomainRefused(ClockUnavailable):
    """A process's clock domain is not provably the host's. `reason` names why (no free text from the file)."""
    def __init__(self, reason):
        super().__init__("clock domain refused: " + reason)
        self.reason = reason


def parse_offsets(raw):
    """True only for the kernel's two zero lines, compared field by field after splitting on whitespace."""
    if type(raw) is not bytes or len(raw) > MAX_OFFSETS_BYTES:
        raise ClockDomainRefused("offsets_malformed")
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError:
        raise ClockDomainRefused("offsets_malformed") from None
    if not text.endswith("\n"):
        raise ClockDomainRefused("offsets_malformed")
    lines = text[:-1].split("\n")
    fields = tuple(tuple(line.split()) for line in lines)
    if len(fields) != 2 or any(len(f) != 3 for f in fields) or (fields[0][0], fields[1][0]) != ("monotonic", "boottime"):
        raise ClockDomainRefused("offsets_malformed")
    if fields != EXPECTED:
        raise ClockDomainRefused("offsets_nonzero")
    return True


def read_domain(proc):
    """The domain facts of the process whose /proc directory is `proc` (for example "/proc/self" or "/proc/123"):
    (time link, raw offsets bytes). Raises ClockDomainRefused when they do not prove the host's domain."""
    try:
        own = os.readlink(os.path.join(proc, "ns", "time"))
        children = os.readlink(os.path.join(proc, "ns", "time_for_children"))
    except OSError:
        raise ClockDomainRefused("no_time_namespace") from None
    if own != children:
        raise ClockDomainRefused("links_differ")
    try:
        fd = os.open(os.path.join(proc, "timens_offsets"), os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
        try:
            raw = os.read(fd, MAX_OFFSETS_BYTES + 1)
        finally:
            os.close(fd)
    except OSError:
        raise ClockDomainRefused("offsets_unreadable") from None
    parse_offsets(raw)
    # The links again: a setns between the two reads would make the offsets describe another namespace.
    try:
        again = os.readlink(os.path.join(proc, "ns", "time"))
        again_children = os.readlink(os.path.join(proc, "ns", "time_for_children"))
    except OSError:
        raise ClockDomainRefused("no_time_namespace") from None
    if (again, again_children) != (own, children):
        raise ClockDomainRefused("links_differ")
    return own, raw
