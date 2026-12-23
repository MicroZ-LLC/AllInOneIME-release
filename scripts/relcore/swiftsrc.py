"""Plan item 4: the active lines of a small Swift source file (Package.swift, AppVersion.swift, Update.swift).

Comments (`//` and nested `/* */`) are blanked, string literals are kept (so `//` in a URL stays), and each line
says whether it lies inside conditional compilation (`#if` ... `#endif`). Each line also has a code view, in which
every character of a string literal's body is LITERAL (review v2 finding 8): declarations and calls are found there,
and a literal's text counts only as the operand the caller expects. Default refuse: anything this cannot read with
certainty (an open comment or string, a stray `#endif`, a NUL character) raises ValueError."""
from __future__ import annotations

import re

DIRECTIVE = re.compile(r"\s*#(if|elseif|else|endif)\b")
STRING_OPEN = re.compile(r'(#*)("""|")')
MAX_DEPTH = 32
LITERAL = "\0"  # a string literal's body in the code view


def _blank(ch: str) -> str:
    return "\n" if ch == "\n" else " "


def strip_comments(text: str) -> tuple:
    """(text with comments blanked, set of line numbers that start inside a string literal, code view)."""
    if LITERAL in text:
        raise ValueError("a NUL character")
    out, code, n, i = [], [], len(text), 0
    in_string_lines = set()
    line = 0
    # Each context: ["code", open parentheses or None at the top level] or ["str", hashes, multiline].
    stack: list = [["code", None]]
    while i < n:
        ctx = stack[-1]
        ch = text[i]
        if ctx[0] == "code":
            if text.startswith("//", i):
                j = text.find("\n", i)
                j = n if j < 0 else j
                out.append(" " * (j - i))
                code.append(out[-1])
                i = j
                continue
            if text.startswith("/*", i):
                depth, j = 1, i + 2
                while depth and j < n:
                    if text.startswith("/*", j):
                        depth, j = depth + 1, j + 2
                    elif text.startswith("*/", j):
                        depth, j = depth - 1, j + 2
                    else:
                        j += 1
                if depth:
                    raise ValueError("an unterminated block comment")
                out.append("".join(_blank(c) for c in text[i:j]))
                code.append(out[-1])
                line += text.count("\n", i, j)
                i = j
                continue
            m = STRING_OPEN.match(text, i)
            if m:
                if len(stack) > MAX_DEPTH:
                    raise ValueError("string interpolation nested too deep")
                stack.append(["str", len(m.group(1)), m.group(2) == '"""'])
                out.append(m.group(0))
                code.append(m.group(0))
                i = m.end()
                continue
            if ctx[1] is not None and ch == "(":
                ctx[1] += 1
            elif ctx[1] is not None and ch == ")":
                if ctx[1] == 0:
                    stack.pop()  # the end of an interpolation
                else:
                    ctx[1] -= 1
            out.append(ch)
            code.append(ch)
            if ch == "\n":
                line += 1
            i += 1
            continue
        # Inside a string literal.
        hashes, multiline = ctx[1], ctx[2]
        close = ('"""' if multiline else '"') + "#" * hashes
        escape = "\\" + "#" * hashes
        if text.startswith(close, i):
            stack.pop()
            out.append(close)
            code.append(close)
            i += len(close)
            continue
        if text.startswith(escape, i):
            j = i + len(escape)
            if j < n and text[j] == "(":
                stack.append(["code", 0])
                out.append(text[i:j + 1])
                code.append(LITERAL * (j + 1 - i))
                i = j + 1
                continue
            if j < n and text[j] == "\n" and not multiline:
                raise ValueError("an unterminated string")
            out.append(text[i:j + 1])
            code.append("".join("\n" if c == "\n" else LITERAL for c in text[i:j + 1]))
            if j < n and text[j] == "\n":
                line += 1
                in_string_lines.add(line)
            i = j + 1
            continue
        if ch == "\n":
            if not multiline:
                raise ValueError("an unterminated string")
            line += 1
            in_string_lines.add(line)
        out.append(ch)
        code.append("\n" if ch == "\n" else LITERAL)
        i += 1
    if len(stack) != 1:
        raise ValueError("an unterminated string or interpolation")
    return "".join(out), in_string_lines, "".join(code)


def active_lines(text: str) -> list:
    """[(line with comments blanked, inside #if)] for each line of text."""
    return [(line, cond) for line, _, cond in lines(text)]


def lines(text: str) -> list:
    """[(line with comments blanked, its code view, inside #if)] for each line of text."""
    kept, in_string, code = strip_comments(text)
    result, depth = [], 0
    for number, (line, code_line) in enumerate(zip(kept.split("\n"), code.split("\n"))):
        m = None if number in in_string else DIRECTIVE.match(line)
        if m and m.group(1) == "if":
            depth += 1
        elif m and m.group(1) == "endif":
            if depth == 0:
                raise ValueError("#endif without #if")
            depth -= 1
        elif m and depth == 0:
            raise ValueError("#%s without #if" % m.group(1))
        result.append((line, code_line, depth > 0 or m is not None))
    if depth:
        raise ValueError("#if without #endif")
    return result
