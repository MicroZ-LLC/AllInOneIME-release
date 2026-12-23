"""Exit codes and the Refusal exception shared by every command."""
from __future__ import annotations

OK = 0
REFUSED = 1  # a check refused; the run must stop
USAGE = 2  # bad usage or invalid input (also injection attempts, broken pins.json)
HUMAN = 3  # needs a human: version burnt, stray asset, branch elsewhere
POSTCHECK = 4  # post-publish check failed; v<prev> was marked Latest again
TIMEOUT = 5  # polling timed out
UNEXPECTED = 10  # unexpected API or tool error (a retry may help)


class Refusal(Exception):
    """A stop with a one-line message and an exit code from the table above.

    `message` is printed (it must hold only our own words and validated values); `detail` is untrusted text
    (an API message, a name from the app) and goes only to the step summary, escaped (rule 4.3)."""

    def __init__(self, message: str, code: int = REFUSED, detail: str | None = None):
        super().__init__(message)
        self.message = one_line(message)
        self.code = code
        self.detail = detail


def usage(message: str) -> Refusal:
    return Refusal(message, USAGE)


def human(message: str) -> Refusal:
    return Refusal(message, HUMAN)


def unexpected(message: str) -> Refusal:
    return Refusal(message, UNEXPECTED)


def one_line(text: str) -> str:
    """Collapse a message to one printable line (annotations must be single lines)."""
    out = []
    for ch in str(text):
        if ch in "\r\n\t":
            out.append(" ")
        elif ord(ch) < 0x20 or ord(ch) == 0x7F:
            out.append("?")
        else:
            out.append(ch)
    return "".join(out).strip()
