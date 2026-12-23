"""Strict Mach-O detection (delta 5.2).

A file whose first bytes are a Mach-O magic must pass every rule, else it is refused as malformed (never treated
as data). Result: None (not Mach-O) or the sorted architecture names."""
from __future__ import annotations

import struct

CPU_NAMES = {
    0x01000007: "x86_64",
    0x0100000C: "arm64",
    0x0000000C: "arm",
    0x00000007: "i386",
}

THIN_LE = (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe")
THIN_BE = (b"\xfe\xed\xfa\xcf", b"\xfe\xed\xfa\xce")
FAT = b"\xca\xfe\xba\xbe"
FAT64 = b"\xca\xfe\xba\xbf"
SWAPPED_FAT = (b"\xbe\xba\xfe\xca", b"\xbf\xba\xfe\xca")
THIN_MIN = 28
MAX_FAT_ARCHS = 20
MAX_ALIGN = 15


class Malformed(ValueError):
    """A file with a Mach-O magic that breaks a rule."""


def cpu_name(cputype: int) -> str:
    return CPU_NAMES.get(cputype, "unknown-0x%08x" % cputype)


def _thin_cputype(head: bytes) -> int | None:
    if head[:4] in THIN_LE:
        return struct.unpack("<I", head[4:8])[0]
    if head[:4] in THIN_BE:
        return struct.unpack(">I", head[4:8])[0]
    return None


def detect(f, size: int) -> list | None:
    """Read from the binary file object `f` (seekable) of `size` bytes."""
    f.seek(0)
    head = f.read(8)
    magic = head[:4]
    if magic in SWAPPED_FAT:
        raise Malformed("byte-swapped fat magic")
    if magic in THIN_LE or magic in THIN_BE:
        if size < THIN_MIN:
            raise Malformed("thin Mach-O shorter than %d bytes" % THIN_MIN)
        return [cpu_name(_thin_cputype(head))]
    if magic not in (FAT, FAT64):
        return None
    if size < 8:
        raise Malformed("truncated fat header")
    count = struct.unpack(">I", head[4:8])[0]
    if not 1 <= count <= MAX_FAT_ARCHS:
        raise Malformed("fat header with %d architectures (a Java class file is refused too)" % count)
    entry = 20 if magic == FAT else 32
    table_end = 8 + count * entry
    if table_end > size:
        raise Malformed("the fat architecture table runs past the end of the file")
    table = f.read(count * entry)
    if len(table) != count * entry:
        raise Malformed("truncated fat architecture table")
    slices, seen = [], set()
    for i in range(count):
        raw = table[i * entry:(i + 1) * entry]
        if magic == FAT:
            cputype, _sub, offset, length, align = struct.unpack(">IIIII", raw)
        else:
            cputype, _sub, offset, length, align, _reserved = struct.unpack(">IIQQII", raw)
        if cputype in seen:
            raise Malformed("two slices for the same cputype")
        seen.add(cputype)
        if align > MAX_ALIGN:
            raise Malformed("slice alignment 2**%d is above 2**%d" % (align, MAX_ALIGN))
        if offset % (1 << align):
            raise Malformed("slice offset not aligned to 2**%d" % align)
        if offset < table_end or length < THIN_MIN or offset + length > size:
            raise Malformed("a slice lies outside the file or over the header")
        slices.append((offset, length, cputype))
    slices.sort()
    for (o1, l1, _), (o2, _, _) in zip(slices, slices[1:]):
        if o1 + l1 > o2:
            raise Malformed("two slices overlap")
    for offset, _, cputype in slices:
        f.seek(offset)
        inner = _thin_cputype(f.read(8))
        if inner is None:
            raise Malformed("a slice does not start with a thin Mach-O magic")
        if inner != cputype:
            raise Malformed("a slice's cputype differs from its fat entry")
    return sorted(cpu_name(c) for _, _, c in slices)


def detect_file(path: str) -> list | None:
    with open(path, "rb") as f:
        f.seek(0, 2)
        size = f.tell()
        return detect(f, size)
