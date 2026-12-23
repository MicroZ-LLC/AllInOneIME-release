"""Section 10, scripts: syntax, shellcheck, no tracing, no printed secrets, mask, Python 3.9 syntax."""
from __future__ import annotations

import ast
import os
import re
import shutil
import subprocess
import tempfile
import unittest

from tests import ACTIONLINT_IMAGE, ROOT, docker_image_ready
SECRET_VARS = ("DEVID_P12_BASE64", "DEVID_P12_PASSWORD", "NOTARY_KEY_P8_BASE64", "UPDATE_MANIFEST_KEY",
               "RELEASE_APP_PRIVATE_KEY", "pw", "p12pw", "p12_b64", "p12_pw", "p8_b64", "manifest_key")
MASK_LINE = 'echo "::add-mask::$pw"'
# owner-setup.sh hands a value it read from the terminal to gh on stdin (printf is a builtin: no argv).
TO_GH_STDIN = re.compile(r"""^\s*if ! printf '%s' "\$(pw|manifest_key)" \| """
                         r"""gh secret set [A-Z_0-9]+ --env [a-z0-9-]+ -R "\$REL"(\s*\\|\s*> /dev/null; then)$""")
# ... and the p12 password to setuplib.py check-p12, which reads it from stdin.
TO_CHECK_P12 = """if ! printf '%s' "$pw" | python3 -E -s "$HERE/setuplib.py" check-p12 --p12 "$p12"; then"""
SKIP_DIRS = {".git", ".venv", "__pycache__"}


def files(pred) -> list:
    out = []
    for dirpath, dirnames, filenames in os.walk(ROOT):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for name in sorted(filenames):
            path = os.path.join(dirpath, name)
            if pred(path):
                out.append(path)
    return out


def is_shell(path: str) -> bool:
    if path.endswith(".sh"):
        return True
    if "/tests/fakebin/" in path and not path.endswith(".py"):
        return True
    return False


SHELL = files(is_shell)
PYTHON = files(lambda p: p.endswith(".py"))


def rel(path: str) -> str:
    return os.path.relpath(path, ROOT)


def shell_kind(path: str) -> str:
    with open(path, encoding="utf-8") as f:
        first = f.readline()
    return "sh" if first.strip() in ("#!/bin/sh",) else "bash"


class Shell(unittest.TestCase):
    def test_there_are_scripts(self):
        self.assertEqual(len([p for p in SHELL if "/scripts/" in p]), 9)

    def test_syntax(self):
        for path in SHELL:
            with self.subTest(rel(path)):
                kind = shell_kind(path)
                proc = subprocess.run([kind, "-n", path], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_strict_mode(self):
        for path in SHELL:
            if "/tests/fakebin/" in path:
                continue
            with self.subTest(rel(path)):
                with open(path, encoding="utf-8") as f:
                    text = f.read()
                want = "set -eu" if shell_kind(path) == "sh" else "set -euo pipefail"
                self.assertIn("\n" + want + "\n", text)

    def test_no_tracing(self):
        for path in SHELL:
            with open(path, encoding="utf-8") as f:
                for n, line in enumerate(f, 1):
                    code = line.split("#", 1)[0]
                    self.assertIsNone(re.search(r"\bset\s+-[a-zA-Z]*x|\bset\s+-o\s+xtrace|bash\s+-x\b", code),
                                      "%s:%d" % (rel(path), n))

    def test_no_secret_is_echoed(self):
        pat = re.compile(r"\b(echo|printf)\b[^#]*\$\{?(%s)\b" % "|".join(SECRET_VARS))
        for path in SHELL:
            with open(path, encoding="utf-8") as f:
                for n, line in enumerate(f, 1):
                    if path.endswith("/scripts/keychain.sh") and line.strip() == MASK_LINE:
                        continue  # the one allowed print: masking the keychain password (rule 4.8)
                    if "printf '%s' \"$UPDATE_MANIFEST_KEY\" | base64 -d" in line:
                        continue  # into a pipe to base64 (sign-manifest.sh), never to the output
                    if path.endswith("/setup/owner-setup.sh") and (TO_GH_STDIN.match(line)
                                                                   or line.strip() == TO_CHECK_P12):
                        continue
                    self.assertIsNone(pat.search(line), "%s:%d echoes a secret" % (rel(path), n))

    def test_keychain_masks_its_password(self):
        with open(os.path.join(ROOT, "scripts", "keychain.sh"), encoding="utf-8") as f:
            self.assertIn('echo "::add-mask::$pw"', f.read())

    def test_sign_manifest_has_no_network_command(self):
        for n, line in code_lines(os.path.join(ROOT, "scripts", "sign-manifest.sh")):
            self.assertIsNone(re.search(r"\b(curl|wget|gh|nc|ssh|scp|git)\b|https?:|/dev/(tcp|udp)", line),
                              "sign-manifest.sh:%d" % n)

    def test_no_deep_signing(self):
        for path in SHELL:
            if "/tests/" in path:
                continue
            with open(path, encoding="utf-8") as f:
                for n, line in enumerate(f, 1):
                    if "codesign" in line and "--deep" in line:
                        self.assertIn("--verify", line, "%s:%d uses --deep outside --verify" % (rel(path), n))

    def test_shellcheck(self):
        docker_image_ready(self)  # shellcheck comes from the actionlint image (0.11.0 there)
        bash_files = [rel(p) for p in SHELL if shell_kind(p) == "bash"]
        sh_files = [rel(p) for p in SHELL if shell_kind(p) == "sh"]
        for kind, group in (("bash", bash_files), ("sh", sh_files)):
            if not group:
                continue
            proc = subprocess.run(["docker", "run", "--rm", "--network", "none", "-v", ROOT + ":/repo:ro", "-w", "/repo",
                                   "--entrypoint", "shellcheck", ACTIONLINT_IMAGE, "-s", kind] + group,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)


TOOLS = ("codesign", "security", "hdiutil", "xcrun", "ditto", "lipo", "spctl", "openssl")
TOOL = re.compile(r"(?<![\w./:,=-])(%s)(?![\w.-])" % "|".join(TOOLS))
# A plain statement, `if ! ...`, `var="$(tool ...)"` (status checked by set -e), or sign-manifest.sh's key pipe
# (`key_der | openssl ...` and `pub="$(key_der | openssl ...)"`, status checked by pipefail).
ALLOWED_PREFIX = re.compile(r"^\s*(if ! )?$|^\s*[A-Za-z_][A-Za-z_0-9]*=\"\$\((key_der \| )?$|^key_der \| $")
COMMAND_PREFIX = re.compile(r"(\$\(|[|&;(!{]|\b(then|do|else|while|until))\s*$")


def code_lines(path: str) -> list:
    """(line number, text) without comment lines; continuation lines joined; heredoc-free scripts only."""
    with open(path, encoding="utf-8") as f:
        raw = f.read().split("\n")
    out, buf, start = [], "", 0
    for n, line in enumerate(raw, 1):
        if not buf and line.lstrip().startswith("#"):
            continue
        if not buf:
            start = n
        if line.endswith("\\"):
            buf += line[:-1] + " "
            continue
        out.append((start, buf + line))
        buf = ""
    return out


SCRIPTS = [p for p in SHELL if "/scripts/" in p or "/setup/" in p]

RESERVED = {"if", "then", "else", "elif", "fi", "do", "done", "while", "until", "!", "{", "}", "esac"}
SEPARATORS = {";", "\n", "|", "||", "&&", "&", "(", ")", ";;"}


def _skip_braces(s: str, i: int, open_: str, close: str) -> int:
    """Index after the bracket matching s[i - 1] (quotes inside are skipped)."""
    depth = 1
    while depth:
        if i >= len(s):
            raise ValueError("unclosed " + open_)
        c = s[i]
        if c == "\\":
            i += 1
        elif c == "'" and open_ != "'":
            i = s.index("'", i + 1)
        elif c == open_:
            depth += 1
        elif c == close:
            depth -= 1
        i += 1
    return i


def _tokens(s: str, i: int, line: int, sub: bool, found: list):
    """Tokens (kind, text, line) from s[i:] up to the end, or to the ')' closing a $( when sub. Commands inside
    $(...) are walked at once and added to found. Returns (tokens, index after, line)."""
    toks, word, wline = [], None, line

    def flush():
        nonlocal word
        if word is not None:
            toks.append(("w", word, wline))
            word = None

    while i < len(s):
        c = s[i]
        if c == "\\" and s.startswith("\\\n", i):
            i, line = i + 2, line + 1
            continue
        if c in " \t":
            flush()
            i += 1
            continue
        if c == "#" and word is None:
            while i < len(s) and s[i] != "\n":
                i += 1
            continue
        if c == "`" or s.startswith("<<", i):
            raise ValueError("backticks and heredocs are not parsed")
        if c == "\n" or c in ";|&()<>":
            if c in "<>" and word is not None and word.isdigit():
                word = None  # a file descriptor: 2> or 2>&1
            flush()
            if c == ")" and sub:
                return toks, i + 1, line
            for op in (";;", "||", "&&", ">&", ">>", "<&"):
                if s.startswith(op, i):
                    break
            else:
                op = c
            kind = "r" if op[0] in "<>" else "o"
            toks.append((kind, op, line))
            if c == "\n":
                line += 1
            i += len(op)
            continue
        if word is None:
            word, wline = "", line
        if c == "'":
            j = s.find("'", i + 1)
            if j < 0:
                raise ValueError("unclosed '")
            word += s[i:j + 1]
            line += s.count("\n", i, j)
            i = j + 1
        elif c == '"' or s.startswith("$(", i) or s.startswith("${", i):
            j = i
            if c == '"':
                j = i + 1
                while True:
                    if j >= len(s):
                        raise ValueError('unclosed "')
                    if s[j] == "\\":
                        j += 2
                    elif s[j] == '"':
                        j += 1
                        break
                    elif s.startswith("$((", j):
                        j = _skip_braces(s, j + 3, "(", ")") + 1
                    elif s.startswith("$(", j):
                        sub_toks, j, line = _tokens(s, j + 2, line, True, found)
                        found.extend(_walk(sub_toks)[0])
                    elif s.startswith("${", j):
                        j = _skip_braces(s, j + 2, "{", "}")
                    else:
                        line += s[j] == "\n"
                        j += 1
            elif s.startswith("$((", i):
                j = _skip_braces(s, i + 3, "(", ")") + 1
            elif s.startswith("$(", i):
                sub_toks, j, line = _tokens(s, i + 2, line, True, found)
                found.extend(_walk(sub_toks)[0])
            else:
                j = _skip_braces(s, i + 2, "{", "}")
            word += s[i:j]
            i = j
        else:
            word += s[i + 1] if c == "\\" else c
            i += 2 if c == "\\" else 1
    if sub:
        raise ValueError("unclosed $(")
    flush()
    return toks, i, line


def _walk(toks: list):
    """(commands, functions): each simple command as (line, argv) and the names of defined functions."""
    commands, functions = [], set()
    i, cmd, pattern = 0, None, False
    while i < len(toks):
        kind, text, line = toks[i]
        if pattern:  # a case pattern list, up to ')', or esac
            if kind == "w" and text == "esac" and (i == 0 or toks[i - 1][1] in (";;", "\n", "in")):
                pattern = False
            elif kind == "o" and text == ")":
                pattern = False
            i += 1
            continue
        if kind == "r":
            i += 2  # the redirection and its target
            continue
        if kind == "o":
            if text == ";;":
                pattern = True
            cmd = None
            i += 1
            continue
        if cmd is not None:
            cmd[1].append(text)
            if cmd[1][0] == "[[" and text == "]]":
                cmd = None
            i += 1
            continue
        if text in RESERVED:
            i += 1
            continue
        if text == "case":
            if i + 2 >= len(toks) or toks[i + 2][1] != "in":
                raise ValueError("case without in on line %d" % line)
            i, pattern = i + 3, True
            continue
        if text == "for":
            while i < len(toks) and toks[i][1] not in (";", "\n"):
                i += 1
            continue
        if i + 2 < len(toks) and toks[i + 1][1] == "(" and toks[i + 2][1] == ")":
            functions.add(text)
            i += 3
            continue
        if re.match(r"^[A-Za-z_][A-Za-z_0-9]*(\[[^]]*\])?=", text):
            i += 1  # an assignment (before a command or alone)
            continue
        cmd = (line, [text])
        commands.append(cmd)
        i += 1
    return commands, functions


def shell_commands(text: str):
    """Every simple command of a bash script as (line, argv), including those inside $(...), and the set of
    function names it defines. Quotes are kept in argv. Backticks and heredocs raise ValueError."""
    found = []
    toks, _, _ = _tokens(text, 0, 1, False, found)
    commands, functions = _walk(toks)
    return sorted(commands + found, key=lambda c: c[0]), functions


class ShellRules(unittest.TestCase):
    """Rule 4.7 and 4.8, checked by parsing the scripts."""

    def test_tool_calls_are_plain_statements_or_if_not(self):
        for path in SCRIPTS:
            for n, line in code_lines(path):
                for m in TOOL.finditer(line):
                    prefix = line[:m.start()]
                    if ALLOWED_PREFIX.match(prefix):
                        rest = line[m.end():]
                        self.assertIsNone(re.search(r"\|\|\s*(true|:)\b|\|\s*grep\s+-q", rest),
                                          "%s:%d: %s failure tolerated or piped to grep -q" % (rel(path), n, m.group(1)))
                        if prefix.strip().endswith("$("):
                            self.assertNotIn("if ", prefix, "%s:%d" % (rel(path), n))
                        continue
                    self.assertIsNone(COMMAND_PREFIX.search(prefix),
                                      "%s:%d: %s is not a plain statement or `if ! ...; then`" % (rel(path), n,
                                                                                                  m.group(1)))

    def test_no_process_substitution_eval_grep_q_or_mkdir_p(self):
        for path in SCRIPTS:
            for n, line in code_lines(path):
                for pat in (r"<\(", r">\(", r"\beval\b", r"\|\s*grep\s+-q", r"\bmkdir\s+-p\b", r"\bmktemp\b"):
                    self.assertIsNone(re.search(pat, line), "%s:%d matches %s" % (rel(path), n, pat))

    def test_rm_only_through_the_checked_helper(self):
        for path in SCRIPTS:
            in_helper = False
            for n, line in code_lines(path):
                if re.match(r"^(rm_checked|rm_secret_files)\(\) \{", line):
                    in_helper = True
                elif in_helper and line.startswith("}"):
                    in_helper = False
                elif re.search(r"(^|[;&|(]|then|do)\s*rm\s", line):
                    self.assertTrue(in_helper, "%s:%d: rm outside rm_checked" % (rel(path), n))
            with open(path, encoding="utf-8") as f:
                text = f.read()
            if "rm_checked() {" in text:
                self.assertIn('"$ROOT"/*', text)
                self.assertIn("refusing to remove a path outside ROOT and RUNNER_TEMP", text)
            if "rm_secret_files() {" in text:  # owner-setup.sh: only the key files given, still regular files
                self.assertIn('if [[ -L $f || ! -f $f ]]; then', text)
                self.assertIn('rm -P -- "$@"', text)
                self.assertEqual(re.findall(r"(?m)^\s*(rm_secret_files .*)$", text),
                                 ['rm_secret_files "${files[@]}"'])
                self.assertEqual(re.findall(r"\bfiles\+?=.*", text),
                                 ['files=()', 'files+=("$p12")', 'files+=("$p8")', 'files+=("$pem")'])

    def test_root_is_absolute_and_set_first(self):
        for path in SCRIPTS:
            with self.subTest(rel(path)):
                lines = code_lines(path)
                roots = [(n, line) for n, line in lines if re.match(r"^\s*(ROOT=|case \"\$outdir\")", line)]
                self.assertTrue(roots, "no ROOT")
                n0, first = roots[0]
                self.assertRegex(first, r'ROOT="\$\(pwd -P\)|ROOT="\$RUNNER_TEMP/|ROOT=\$outdir ;; \*\) ROOT="\$\(pwd -P\)/'
                                        r'|ROOT="\$\(cd "\$1" && pwd -P\)"'
                                        r'|ROOT="\$\(cd "\$\(dirname "\$\{BASH_SOURCE\[0\]\}"\)/\.\." && pwd -P\)"$')
                for n, line in lines:
                    if re.search(r"\bmkdir\b", line) and "ROOT" not in line and "() {" not in line:
                        self.assertGreater(n, n0, "%s:%d: mkdir before ROOT" % (rel(path), n))
                if "RUNNER_TEMP/" in first:
                    with open(path, encoding="utf-8") as f:
                        self.assertIn('[[ ${RUNNER_TEMP:-} == /* ]]', f.read())

    def test_sign_manifest_commands(self):
        """Delta 6: sign-manifest.sh calls only base64, openssl, tail, printf, rm, cat, wc and
        `python3 ... rel.py ed25519-verify`, plus bash builtins and its own functions."""
        path = os.path.join(ROOT, "scripts", "sign-manifest.sh")
        with open(path, encoding="utf-8") as f:
            text = f.read()
        commands, functions = shell_commands(text)
        self.assertEqual(functions, {"usage", "die", "rm_checked", "key_der", "cleanup"})
        allowed = {"base64", "openssl", "tail", "printf", "rm", "cat", "wc", "python3"}
        builtins = {"set", "umask", "export", "echo", "exit", "local", "cd", "pwd", "unset", "trap", "[", "[["}
        seen = set()
        for n, argv in commands:
            seen.add(argv[0])
            self.assertIn(argv[0], allowed | builtins | functions, "sign-manifest.sh:%d calls %s" % (n, argv[0]))
            if argv[0] == "python3":
                self.assertEqual(argv[:5], ["python3", "-E", "-s", '"$HERE/rel.py"', "ed25519-verify"])
        self.assertTrue({"base64", "openssl", "python3", "rm"} <= seen, seen)

    def test_sign_manifest_checks_the_key_before_any_command(self):
        """Delta 6: a missing or empty UPDATE_MANIFEST_KEY exits 2 before any command (test_scripts runs it too)."""
        with open(os.path.join(ROOT, "scripts", "sign-manifest.sh"), encoding="utf-8") as f:
            text = f.read()
        check = '[ -n "${UPDATE_MANIFEST_KEY:-}" ] || die 2'
        self.assertEqual(text.count(check), 1)
        before, _ = shell_commands(text.split(check, 1)[0])
        self.assertTrue({argv[0] for _, argv in before} <= {"set", "umask", "export", "usage", "echo", "exit", "["},
                        before)

    def test_shell_commands_parser(self):
        commands, functions = shell_commands(
            'f() { echo "$(g "$x" | h)"; }\ncase "$1" in -a|b) i 2>&1 ;; *) X=1 j >&2 ;; esac\n'
            "for p in \"$@\"; do [[ $p =~ $re ]] || k '$(no)'; done\nl=\"${a[@]+\"${a[@]}\"}\" m $((n + 1)) \\\n  --o\n")
        self.assertEqual(functions, {"f"})
        self.assertEqual([(n, argv[0]) for n, argv in commands],
                         [(1, "echo"), (1, "g"), (1, "h"), (2, "i"), (2, "j"), (3, "[["), (3, "k"), (4, "m")])
        self.assertEqual(commands[-1][1], ["m", "$((n + 1))", "--o"])
        for bad in ("echo `x`", "cat <<EOF\nx\nEOF\n", "echo 'open"):
            with self.assertRaises(ValueError):
                shell_commands(bad)

    def test_traps(self):
        for name in ("sign.sh", "notarize.sh"):
            with open(os.path.join(ROOT, "scripts", name), encoding="utf-8") as f:
                self.assertIn("\ntrap cleanup EXIT INT TERM\n", f.read())

    def test_add_mask_is_one_exact_line(self):
        found = []
        for path in SHELL + PYTHON:
            with open(path, encoding="utf-8") as f:
                for n, line in enumerate(f, 1):
                    if "add-mask" in line and "/tests/" not in path:
                        found.append((rel(path), line.strip()))
        self.assertEqual(found, [("scripts/keychain.sh", 'echo "::add-mask::$pw"')])

    def test_notarize_captures_status_and_output_separately(self):
        with open(os.path.join(ROOT, "scripts", "notarize.sh"), encoding="utf-8") as f:
            text = f.read()
        self.assertRegex(text, r"\nset \+e\nxcrun notarytool submit [^\n]*> \"\$ROOT/submit\.json\" "
                               r"2> \"\$ROOT/submit\.err\"\nrc=\$\?\nset -e\n")


class Python(unittest.TestCase):
    def test_python_39_syntax_and_future_import(self):
        self.assertGreater(len(PYTHON), 20)
        for path in PYTHON:
            with self.subTest(rel(path)):
                with open(path, encoding="utf-8") as f:
                    source = f.read()
                tree = ast.parse(source, filename=path, feature_version=(3, 9))
                body = tree.body
                if body and isinstance(body[0], ast.Expr) and isinstance(getattr(body[0], "value", None), ast.Constant) \
                        and isinstance(body[0].value.value, str):
                    body = body[1:]
                self.assertTrue(body, "empty module")
                first = body[0]
                self.assertTrue(isinstance(first, ast.ImportFrom) and first.module == "__future__"
                                and [a.name for a in first.names] == ["annotations"],
                                "%s must start with `from __future__ import annotations`" % rel(path))

    def test_no_match_statement_or_removeprefix(self):
        for path in PYTHON:
            with open(path, encoding="utf-8") as f:
                source = f.read()
            for needle in ("." + "removeprefix(", "." + "removesuffix("):
                self.assertFalse(needle in source, "%s uses a 3.9-only string method" % rel(path))

    def test_shipped_python_is_stdlib_only(self):
        allowed_third_party = set()
        for top in ("scripts", "tools", "setup"):
            for path in [p for p in PYTHON if rel(p).startswith(top + "/")]:
                with open(path, encoding="utf-8") as f:
                    tree = ast.parse(f.read())
                for node in ast.walk(tree):
                    names = []
                    if isinstance(node, ast.Import):
                        names = [a.name.split(".")[0] for a in node.names]
                    elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                        names = [node.module.split(".")[0]]
                    for name in names:
                        if name in ("relcore", "setuplib", "rel") or name in allowed_third_party:
                            continue
                        self.assertIn(name, STDLIB, "%s imports %s" % (rel(path), name))


STDLIB = {"__future__", "argparse", "ast", "base64", "binascii", "contextlib", "copy", "datetime", "hashlib", "http",
          "io", "json", "os", "plistlib", "posixpath", "re", "shlex", "shutil", "ssl", "stat", "struct", "subprocess",
          "sys", "tarfile", "tempfile", "threading", "time", "typing", "unicodedata", "urllib", "zipfile", "glob", "textwrap",
          "collections"}


if __name__ == "__main__":
    unittest.main()


class OfflineRunner(unittest.TestCase):
    """Review finding 17: the offline suite installs nothing; it checks its two host tools first."""

    def test_run_all_installs_nothing(self):
        with open(os.path.join(ROOT, "tests", "run-all.sh"), encoding="utf-8") as f:
            text = f.read()
        for word in ("pip", "pip3", "venv", "install"):
            self.assertIsNone(re.search(r"\b%s\b" % word, text), word)

    def test_preflight_names_missing_or_old_tools(self):
        from tests import run_groups
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        self.assertEqual(run_groups.preflight(), [])  # this host: PyYAML and OpenSSL 3
        problems = run_groups.preflight(path=tmp, has_yaml=False)
        self.assertEqual(len(problems), 2)
        self.assertIn("PyYAML", problems[0])
        self.assertIn("OpenSSL 3", problems[1])
        with open(os.path.join(tmp, "openssl"), "w") as f:
            f.write("#!/bin/sh\necho 'LibreSSL 3.3.6'\n")
        os.chmod(os.path.join(tmp, "openssl"), 0o755)
        self.assertIn("LibreSSL 3.3.6", run_groups.preflight(path=tmp)[0])
