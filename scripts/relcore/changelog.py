"""The two changelogs at R: the version's section and its summary line (delta section 6 step 5)."""
from __future__ import annotations

import datetime
import re
import unicodedata

from .errors import Refusal

NAMES = {"en": "CHANGELOG.md", "zh": "CHANGELOG.zh-CN.md"}
FORBIDDEN_CHARS = set("`*_[]<>|\\")
DOMAIN_RE = re.compile(r"(?i)\b[a-z0-9-]+\.(com|net|org|io|cn|app|dev|ai)\b")


def _text(data: bytes, lang: str) -> str:
    """The file as text: strict UTF-8 and no carriage return anywhere."""
    try:
        text = data.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        raise Refusal("%s is not valid UTF-8" % NAMES[lang])
    if "\r" in text:
        raise Refusal("%s holds a carriage return" % NAMES[lang])
    return text


def _heading_index(lines: list, version: str, lang: str) -> int:
    """The index of the one heading line of the version; zero or two → refuse; the date must exist."""
    v = re.escape(version)
    pat = re.compile(r"## %s \((\d{4})-(\d{2})-(\d{2})\)" % v if lang == "en" else
                     r"## %s（(\d{4})-(\d{2})-(\d{2})）" % v)
    found = [(i, m) for i, m in ((i, pat.fullmatch(line)) for i, line in enumerate(lines)) if m]
    if len(found) != 1:
        raise Refusal("%s has %s heading for %s" % (NAMES[lang], "no" if not found else "more than one", version))
    i, m = found[0]
    try:
        datetime.date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
    except ValueError:
        raise Refusal("%s: the %s heading has no real calendar date" % (NAMES[lang], version))
    return i


def section(data: bytes, version: str, lang: str) -> list:
    """Lines of the version's section, without its heading, up to the next '## ' heading."""
    lines = _text(data, lang).split("\n")
    out = []
    for line in lines[_heading_index(lines, version, lang) + 1:]:
        if line.startswith("## "):
            break
        out.append(line)
    return out


def summary_line(data: bytes, version: str, lang: str, prefix: str) -> str:
    """The rest of the first non-empty line after the heading, which must start with prefix; unchanged."""
    for line in section(data, version, lang):
        if line != "":
            if not line.startswith(prefix):
                raise Refusal("%s: the first line of the %s section must start with %r"
                              % (NAMES[lang], version, prefix.strip()))
            return line[len(prefix):]
    raise Refusal("%s: the %s section is empty" % (NAMES[lang], version))


def summary_problems(text: str, min_chars: int, max_chars: int) -> list:
    problems = []
    if not min_chars <= len(text) <= max_chars:
        problems.append("not %d to %d characters long" % (min_chars, max_chars))
    if unicodedata.normalize("NFC", text) != text:
        problems.append("not in Unicode NFC form")
    if text.startswith(" ") or text.endswith(" "):
        problems.append("starts or ends with a space")
    for c in text:
        cat = unicodedata.category(c)
        if cat.startswith("C") or cat in ("Zl", "Zp") or (cat == "Zs" and c != " "):
            problems.append("holds a control, format, unassigned or special space character (U+%04X)" % ord(c))
            break
    bad = sorted(set(c for c in text if c in FORBIDDEN_CHARS))
    if bad:
        problems.append("holds forbidden character(s) %s" % " ".join(bad))
    if "://" in text or "www." in text.lower():
        problems.append("holds a URL")
    elif DOMAIN_RE.search(text):
        problems.append("holds a domain name")
    return problems


def summaries(en_data: bytes, zh_data: bytes, version: str, pins: dict) -> dict:
    """{"en": ..., "zh": ...}: the checked summary lines of the version."""
    s = pins["summary"]
    out = {}
    for lang, data, prefix in (("en", en_data, s["en_prefix"]), ("zh", zh_data, s["zh_prefix"])):
        line = summary_line(data, version, lang, prefix)
        problems = summary_problems(line, s["min_chars"], s["max_chars"])
        if problems:
            raise Refusal("the %s summary of %s: %s" % (lang, version, "; ".join(problems)))
        out[lang] = line
    return out


def release_body(en_data: bytes, zh_data: bytes, version: str) -> str:
    """Release notes: the two sections, English then Chinese."""
    parts = []
    for title, data, lang in (("## English", en_data, "en"), ("## 中文", zh_data, "zh")):
        parts.append(title + "\n\n" + "\n".join(section(data, version, lang)).strip() + "\n")
    return "\n".join(parts)


def checksum_lines(notes: str, dmg: str) -> list:
    """The lines of release notes that carry a checksum of the DMG: ship adds its one line, and the post-check wants
    it exactly once, so a changelog section must hold none (review v3 finding B)."""
    prefix = "SHA-256 (%s): " % dmg
    return [x for x in notes.splitlines() if x.startswith(prefix)]
