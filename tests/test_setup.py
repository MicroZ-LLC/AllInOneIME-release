"""Delta section 10: setup/owner-setup.sh (apply, secrets, audit), setuplib.py and audit.py."""
from __future__ import annotations

import base64
import contextlib
import copy
import fcntl
import hashlib
import hmac
import io
import json
import os
import re
import select
import shutil
import signal
import ssl
import subprocess
import sys
import tempfile
import termios
import time
import unittest
from unittest import mock

from tests import ROOT

SETUP = os.path.join(ROOT, "setup")
SNAPSHOT = os.path.join(ROOT, "tests", "fixtures", "owner-setup-apply.txt")
FAKEBIN = os.path.join(ROOT, "tests", "fakebin")
if SETUP not in sys.path:
    sys.path.insert(0, SETUP)

import audit  # noqa: E402
import setuplib  # noqa: E402

OWNER, ASSISTANT, OWNER_ID = "melatonin98034", "microz-assistant", 4242
ARGS = ["--owner", OWNER, "--assistant", ASSISTANT, "--release-app-id", "1"]
VALUES = {"assistant": ASSISTANT, "app_id": "1", "owner_id": str(OWNER_ID)}
ORG = "MicroZ-LLC"
REL = "MicroZ-LLC/AllInOneIME-release"
APP = "MicroZ-LLC/AllInOneIME"
FAKE_RM = """#!/usr/bin/env bash
# Test-only rm: logs its arguments; drops BSD rm's -P (GNU rm has no -P).
set -euo pipefail
printf '%s\\n' "$*" >> "$FAKE_RM_LOG"
args=()
for a in "$@"; do
  if [[ $a != -P ]]; then
    args+=("$a")
  fi
done
exec /bin/rm "${args[@]}"
"""
FAKE_PYTHON = """#!/usr/bin/env bash
# Test-only python3: logs its arguments, then runs the real one.
set -euo pipefail
printf '%%s\\n' "$*" >> "$FAKE_PYTHON_LOG"
exec '%s' "$@"
""" % sys.executable
OPENSSL = "/usr/bin/openssl"  # the one setuplib.py runs: LibreSSL on macOS, OpenSSL 3 on Ubuntu
P8 = b"-----BEGIN TEST FILE-----\nnot a key: the p8 stand-in\n-----END TEST FILE-----\n"
PEM = b"-----BEGIN TEST FILE-----\nnot a key: the pem stand-in\n-----END TEST FILE-----\n"
PASSWORD = "p12-test-word"
SPACED = "  p12 test  word "
KEYCHAIN_KEY = "manifest-key-stand-in-from-keychain"
TTY_KEY = "manifest-key-stand-in-from-tty"
SECRET_ORDER = [("DEVID_P12_BASE64", "1-sign-rc"), ("DEVID_P12_PASSWORD", "1-sign-rc"),
                ("NOTARY_KEY_P8_BASE64", "1-sign-rc"), ("RELEASE_APP_PRIVATE_KEY", "2-ship-to-all-users"),
                ("UPDATE_MANIFEST_KEY", "2-ship-to-all-users")]
FILE_FLAGS = ("--p12", "--notary-p8", "--app-pem")
FILE_SECRETS = (SECRET_ORDER[:2], SECRET_ORDER[2:3], SECRET_ORDER[3:])  # what each of the three files stands for
SUBSETS = ((0,), (1,), (2,), (0, 1), (0, 2), (1, 2), (0, 1, 2))


def git(cwd, *args):
    env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid", GIT_COMMITTER_NAME="t",
               GIT_COMMITTER_EMAIL="t@example.invalid")
    return subprocess.run(["git", "-C", cwd] + list(args), check=True, stdout=subprocess.PIPE,
                          universal_newlines=True, env=env).stdout.strip()


# The terminal prompts of owner-setup.sh (bash `read -p` writes them to stderr just before it reads /dev/tty).
PROMPTS = (b"apply? [y/N] ", b"Password of the .p12 file: ", b"Manifest signing key (base64): ")


def run_on_tty(cmd, env, cwd, typed: bytes, timeout: float = 120):
    """Run cmd in a new session whose controlling terminal is a pty; `typed` is what the user types there, one line
    per prompt. On macOS (review findings 17 and v2 11) a write to a master whose slave no process holds open fails
    with EIO, and input typed before the script reads its terminal can be lost. So the child keeps its own slave
    descriptor through exec and the parent closes its copy before waiting; each line is typed only once the
    script's prompt for it has appeared; at the timeout the whole session is killed and reaped."""
    lines = typed.splitlines(keepends=True)
    master, slave = os.openpty()
    try:
        proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                env=env, cwd=cwd, start_new_session=True, pass_fds=(slave,),
                                preexec_fn=lambda: fcntl.ioctl(slave, termios.TIOCSCTTY, 0))
    finally:
        os.close(slave)
    out, err, screen = bytearray(), bytearray(), bytearray()
    buffers = {proc.stdout.fileno(): out, proc.stderr.fileno(): err, master: screen}
    pipes = {proc.stdout.fileno(), proc.stderr.fileno()}
    deadline = time.monotonic() + timeout
    sent = 0
    try:
        while pipes:
            left = deadline - time.monotonic()
            if left <= 0:
                raise subprocess.TimeoutExpired(cmd, timeout)
            for fd in select.select(list(pipes) + ([master] if master in buffers else []), [], [], left)[0]:
                try:
                    chunk = os.read(fd, 4096)
                except OSError:  # the master once no process holds the slave
                    chunk = b""
                if chunk:
                    buffers[fd] += chunk
                elif fd == master:
                    del buffers[master]
                else:
                    pipes.discard(fd)
            prompts = sum(err.count(p) for p in PROMPTS)
            while sent < min(prompts, len(lines)):
                os.write(master, lines[sent])
                sent += 1
        proc.wait(timeout=max(deadline - time.monotonic(), 0.1))
    except subprocess.TimeoutExpired:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(proc.pid, signal.SIGKILL)
        proc.wait()
        raise AssertionError("%s did not finish within %d s (killed); stderr: %s" % (cmd[0], timeout, bytes(err)))
    finally:
        proc.stdout.close()
        proc.stderr.close()
        os.close(master)
    return subprocess.CompletedProcess(cmd, proc.returncode, out.decode(), err.decode()), bytes(screen)


class Terminal(unittest.TestCase):
    """run_on_tty itself (review v2 finding 11)."""

    def test_each_line_is_typed_after_its_prompt(self):
        """Input typed before the child reads its terminal may be lost (on macOS; this child discards it itself):
        nothing is typed before the prompt that asks for it."""
        child = ("import os, sys, termios, time\n"
                 "fd = os.open('/dev/tty', os.O_RDWR)\n"
                 "for prompt in ('apply? [y/N] ', 'Password of the .p12 file: '):\n"
                 "    time.sleep(0.3)\n"
                 "    termios.tcflush(fd, termios.TCIFLUSH)\n"
                 "    sys.stderr.write(prompt)\n"
                 "    sys.stderr.flush()\n"
                 "    print('got ' + os.read(fd, 100).decode().strip(), flush=True)\n")
        proc, _ = run_on_tty([sys.executable, "-c", child], dict(os.environ), ROOT, b"y\npw\n", timeout=30)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout, "got y\ngot pw\n")

    def test_a_child_that_never_ends_is_killed_and_reaped(self):
        with tempfile.TemporaryDirectory() as tmp:
            pidfile = os.path.join(tmp, "pid")
            child = "import os, time\nopen(%r, 'w').write(str(os.getpid()))\ntime.sleep(60)\n" % pidfile
            start = time.monotonic()
            with self.assertRaises(AssertionError):
                run_on_tty([sys.executable, "-c", child], dict(os.environ), ROOT, b"y\n", timeout=2)
            self.assertLess(time.monotonic() - start, 30)
            with open(pidfile) as f:
                pid = int(f.read())
        with self.assertRaises(ProcessLookupError):  # killed and reaped: not even a zombie is left
            os.kill(pid, 0)


def der(tag: int, *parts: bytes) -> bytes:
    body = b"".join(parts)
    size = b"" if len(body) < 128 else len(body).to_bytes((len(body).bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(size) if size else len(body)]) + size + body


def der_items(data: bytes) -> list:
    """(tag, content, the whole element) of each element in data."""
    out, i = [], 0
    while i < len(data):
        size, start = data[i + 1], i + 2
        if size & 0x80:
            start += size & 0x7f
            size = int.from_bytes(data[i + 2:start], "big")
        out.append((data[i], data[start:start + size], data[i:start + size]))
        i = start + size
    return out


OID_DATA = der(6, bytes.fromhex("2a864886f70d010701"))


def p12_contents(path: str) -> dict:
    """The parts of a .p12 file written by openssl: "certs" (it encrypts these) and "keys" (each key is wrapped)."""
    auth_safe = der_items(der_items(read(path))[0][1])[1][1]
    octets = der_items(der_items(auth_safe)[1][1])[0][1]
    parts: dict = {"certs": b"", "keys": b""}
    for _, content, whole in der_items(der_items(octets)[0][1]):
        parts["keys" if content.startswith(OID_DATA) else "certs"] += whole
    return parts


def join_p12(path: str, *contents: bytes) -> str:
    """A .p12 file with these parts in this order. `openssl pkcs12 -export` writes one key only, so the parts of
    several files with PASSWORD are put together here, under a new checksum (RFC 7292, appendix B, with SHA-1)."""
    safe, salt = der(0x30, *contents), b"testsalt"
    word = (PASSWORD + "\0").encode("utf-16-be")
    block = hashlib.sha1(b"\x03" * 64 + (salt * 8) + (word * 64)[:-(-len(word) // 64) * 64]).digest()
    digest = hmac.new(block, safe, "sha1").digest()
    sha1 = der(0x30, der(6, bytes.fromhex("2b0e03021a")), der(5))
    with open(path, "wb") as f:
        f.write(der(0x30, der(2, b"\x03"), der(0x30, OID_DATA, der(0xa0, der(4, safe))),
                    der(0x30, der(0x30, sha1, der(4, digest)), der(4, salt), der(2, b"\x01"))))
    return path


class Identities:
    """Real .p12 files with throwaway self-signed certificates, all with PASSWORD but `spaced`: `good` (certificate and
    key), `spaced` (the same with the password SPACED), `no_key` (the same certificate alone) and `other` (another
    certificate with its key). `sha1` is the SHA-1 of the certificate in `good`, worked out here without openssl.
    `too_many` are files with more than one identity, by what they hold; `with_ca` hold the good identity and a
    certificate without a key; `named` has a name before it."""

    def __init__(self):
        self.tmp = tempfile.mkdtemp(prefix="owner-setup-p12-")
        key, cert = self.certificate("pinned")
        self.good = self.p12("good", "-inkey", key, "-in", cert)
        self.spaced = self.p12("spaced", "-inkey", key, "-in", cert, password=SPACED)
        self.no_key = self.p12("no-key", "-nokeys", "-in", cert)
        with open(cert, encoding="ascii") as f:
            self.sha1 = hashlib.sha1(ssl.PEM_cert_to_DER_cert(f.read())).hexdigest().upper()
        other_key, other_cert = self.certificate("other")
        self.other = self.p12("other", "-inkey", other_key, "-in", other_cert)
        self.named = self.p12("named", "-inkey", key, "-in", cert, "-name", "Developer ID Application: \u7532 (TEST)")
        a, b = p12_contents(self.good), p12_contents(self.other)
        alone = p12_contents(self.p12("ca", "-nokeys", "-in", other_cert))["certs"]
        self.too_many = {label: join_p12(os.path.join(self.tmp, label.replace(" ", "-") + ".p12"), *parts)
                         for label, parts in {
                             "two identities": (a["certs"], a["keys"], b["certs"], b["keys"]),
                             "two identities, the other first": (b["certs"], b["keys"], a["certs"], a["keys"]),
                             "two keys": (a["certs"], a["keys"], b["keys"]),
                             "two keys, the other first": (b["keys"], a["certs"], a["keys"]),
                             "two client certificates": (a["certs"], a["keys"], b["certs"]),
                             "two client certificates, the other first": (b["certs"], a["certs"], a["keys"]),
                         }.items()}
        self.with_ca = [self.p12("with-ca", "-inkey", key, "-in", cert, "-certfile", other_cert),
                        join_p12(os.path.join(self.tmp, "ca-first.p12"), alone, a["certs"], a["keys"])]
        self.joined = join_p12(os.path.join(self.tmp, "joined.p12"), a["certs"], a["keys"])

    def openssl(self, *args) -> None:
        subprocess.run([OPENSSL, *args], check=True, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL)

    def certificate(self, name) -> tuple:
        key, cert = os.path.join(self.tmp, name + ".key"), os.path.join(self.tmp, name + ".crt")
        self.openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=throwaway " + name, "-days", "2",
                     "-keyout", key, "-out", cert)
        return key, cert

    def p12(self, name, *args, password=PASSWORD) -> str:
        path = os.path.join(self.tmp, name + ".p12")
        self.openssl("pkcs12", "-export", *args, "-out", path, "-passout", "pass:" + password)
        return path

    def close(self):
        shutil.rmtree(self.tmp, ignore_errors=True)


def read(path) -> bytes:
    with open(path, "rb") as f:
        return f.read()


class Clone:
    """A temporary git repository holding a copy of setup/ (the script checks HEAD and a clean tree) and a pins.json
    that names the throwaway certificate."""

    def __init__(self, ids: Identities):
        self.p12 = read(ids.good)
        self.tmp = tempfile.mkdtemp(prefix="owner-setup-")
        self.repo = os.path.join(self.tmp, "repo")
        shutil.copytree(SETUP, os.path.join(self.repo, "setup"), ignore=shutil.ignore_patterns("__pycache__"))
        with open(os.path.join(ROOT, "pins.json"), encoding="utf-8") as f:
            pins = json.load(f)
        with open(os.path.join(self.repo, "pins.json"), "w", encoding="utf-8") as f:
            json.dump(dict(pins, developer_id_cert_sha1=ids.sha1), f)
        with open(os.path.join(self.repo, ".gitignore"), "w") as f:
            f.write("__pycache__/\n")
        git(self.tmp, "init", "-q", self.repo)
        git(self.repo, "add", "-A")
        git(self.repo, "commit", "-q", "-m", "setup")
        self.head = git(self.repo, "rev-parse", "HEAD")
        self.log = os.path.join(self.tmp, "fake.log")
        self.rm_log = os.path.join(self.tmp, "rm.log")
        self.python_log = os.path.join(self.tmp, "python.log")
        self.gh_dir = os.path.join(self.tmp, "gh")
        os.makedirs(os.path.join(self.gh_dir, "api"))
        self.bin = os.path.join(self.tmp, "bin")
        os.makedirs(self.bin)
        for name, text in (("rm", FAKE_RM), ("python3", FAKE_PYTHON)):
            with open(os.path.join(self.bin, name), "w") as f:
                f.write(text)
            os.chmod(os.path.join(self.bin, name), 0o755)
        os.makedirs(os.path.join(self.tmp, "tmpdir"))
        self.keys = os.path.join(self.tmp, "keys")
        os.makedirs(self.keys)
        self.env = {"PATH": os.pathsep.join([self.bin, FAKEBIN, os.environ.get("PATH", "/usr/bin:/bin")]),
                    "HOME": self.tmp, "LANG": "C.UTF-8", "FAKE_LOG": self.log, "FAKE_GH_DIR": self.gh_dir,
                    "FAKE_STATE": os.path.join(self.tmp, "state"), "FAKE_RM_LOG": self.rm_log,
                    "FAKE_PYTHON_LOG": self.python_log, "TMPDIR": os.path.join(self.tmp, "tmpdir")}

    def cmd(self, args, expect=None) -> list:
        cmd = [os.path.join(self.repo, "setup", "owner-setup.sh")]
        if expect is not False:
            cmd += ["--expect-commit", self.head if expect is None else expect]
        return cmd + list(args)

    def run(self, *args, expect=None, env=None):
        """No controlling terminal: reading /dev/tty fails."""
        return subprocess.run(self.cmd(args, expect), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              universal_newlines=True, env=dict(self.env, **(env or {})), cwd=self.repo,
                              start_new_session=True, timeout=120)

    def run_tty(self, *args, typed: bytes, env=None):
        return run_on_tty(self.cmd(args), dict(self.env, **(env or {})), self.repo, typed)

    def entries(self) -> list:
        if not os.path.exists(self.log):
            return []
        with open(self.log) as f:
            return [json.loads(x) for x in f]

    def calls(self) -> list:
        """The gh and security calls (the git and openssl fakes run the real tools and are logged too)."""
        return [c for c in self.entries() if c[0] in ("gh", "gh-stdin", "security")]

    def api(self, path, doc):
        with open(os.path.join(self.gh_dir, "api", path.replace("/", "_") + ".json"), "w") as f:
            json.dump(doc, f)

    def logged_in(self, login=OWNER):
        self.api("user", {"login": login, "id": OWNER_ID})
        self.api("users/" + OWNER, {"login": OWNER, "id": OWNER_ID})

    def key_files(self) -> list:
        out = []
        for name, data in (("devid.p12", self.p12), ("AuthKey_TEST.p8", P8), ("app.pem", PEM)):
            path = os.path.join(self.keys, name)
            with open(path, "wb") as f:
                f.write(data)
            out.append(path)
        return out

    def sets(self) -> list:
        """(secret, environment) of each `gh secret set`, in order."""
        return [(c[3], c[5]) for c in self.calls() if c[:3] == ["gh", "secret", "set"]]

    def forget(self):
        """Start the logs and the fakes' counters again."""
        for path in (self.log, self.rm_log, self.python_log):
            if os.path.exists(path):
                os.remove(path)
        shutil.rmtree(self.env["FAKE_STATE"], ignore_errors=True)

    def files_with(self, value: bytes) -> list:
        """The files that hold value; the fakes' log is left out (it records what gh got on stdin)."""
        found = []
        for top, _, names in os.walk(self.tmp):
            found += [os.path.join(top, n) for n in names
                      if os.path.join(top, n) != self.log and value in read(os.path.join(top, n))]
        return found

    def close(self):
        shutil.rmtree(self.tmp, ignore_errors=True)


def secret_args(files, given=(0, 1, 2)) -> list:
    return ["--phase", "secrets"] + [x for i in given for x in (FILE_FLAGS[i], files[i])]


class OwnerSetupScript(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ids = Identities()
        cls.addClassCleanup(cls.ids.close)

    def setUp(self):
        self.c = Clone(self.ids)
        self.addCleanup(self.c.close)

    def test_dry_run_apply_snapshot(self):
        proc = self.c.run(*ARGS, "--dry-run")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        with open(SNAPSHOT, encoding="utf-8") as f:
            self.assertEqual(proc.stdout, f.read())
        self.assertEqual(proc.stdout.splitlines()[-1],
                         'PUT repos/%s/collaborators/%s {"permission": "push"}' % (REL, ASSISTANT))
        self.assertEqual(self.c.calls(), [], "a dry run must not call gh")
        self.assertEqual(proc.stdout, self.c.run(*ARGS, "--phase", "apply", "--dry-run").stdout)

    def test_dry_run_audit_and_secrets(self):
        proc = self.c.run(*ARGS, "--phase", "audit", "--dry-run")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("would read: GET repos/%s/environments/1-sign-rc/secrets\n" % REL, proc.stdout)
        self.assertIn("would read: GET orgs/MicroZ-LLC/installations\n", proc.stdout)
        files = self.c.key_files()
        for given in SUBSETS:
            with self.subTest(given):
                proc = self.c.run(*ARGS, "--dry-run", *secret_args(files, given))
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertEqual([x for x in proc.stdout.splitlines() if x.startswith("would set")],
                                 ["would set %s in %s" % x for i in given for x in FILE_SECRETS[i]])
                self.assertEqual(len(re.findall(r"(?m)^would delete ", proc.stdout)), 1)
        self.assertTrue(all(os.path.exists(f) for f in files))
        self.assertEqual(self.c.calls(), [])

    def test_refusals(self):
        proc = self.c.run(*ARGS, "--dry-run", expect="0" * 40)
        self.assertEqual(proc.returncode, 3)
        self.assertIn("HEAD is not --expect-commit", proc.stderr)
        self.c.logged_in("someone-else")
        proc = self.c.run(*ARGS)
        self.assertEqual(proc.returncode, 3)
        self.assertIn("another account", proc.stderr)
        self.assertEqual(self.c.calls(), [["gh", "api", "--jq", ".login", "user"]])
        with open(os.path.join(self.c.repo, "stray.txt"), "w") as f:
            f.write("x\n")
        proc = self.c.run(*ARGS, "--dry-run")
        self.assertEqual(proc.returncode, 3)
        self.assertIn("not clean", proc.stderr)

    def test_bad_arguments(self):
        good = dict(zip(ARGS[::2], ARGS[1::2]))
        cases = [{"--owner": "-bad"}, {"--owner": "bad--login"}, {"--owner": "bad-"}, {"--owner": "a" * 40},
                 {"--owner": "a-" * 19 + "aa"}, {"--assistant": "x y"}, {"--assistant": "äbc"},
                 {"--assistant": ""}, {"--release-app-id": "0"}, {"--release-app-id": "01"},
                 {"--release-app-id": "12a"}, {"--release-app-id": ""}, {"--release-app-id": "1" * 11},
                 {"--release-app-id": "1\n2"}]
        for over in cases:
            with self.subTest(over):
                args = [x for kv in dict(good, **over).items() for x in kv]
                proc = self.c.run(*args, "--dry-run")
                self.assertEqual(proc.returncode, 2, proc.stderr)
                self.assertIn("usage: owner-setup.sh", proc.stderr)
        files = self.c.key_files()
        for args in ([*ARGS, "--phase", "nope"], [*ARGS, "--phase", "all"], [*ARGS, "--phase", "release-repo"],
                     [*ARGS, "--phase", "sandbox"], [*ARGS, "--phase", "org"], ARGS[:4], [*ARGS, "--phase"],
                     [*ARGS, "--bogus"], [*ARGS, "--sandbox-repo", "x"], [*ARGS, "--dry-run", "--dry-run"],
                     [*ARGS, "--owner", OWNER], [*ARGS, "--p12", files[0]], [*ARGS, "--phase", "audit", "--app-pem",
                                                                             files[2]],
                     [*ARGS, "--phase", "secrets"], [*ARGS, "--phase", "secrets", "--dry-run"],
                     [*ARGS, "--phase", "secrets", "--p12", ""]):
            with self.subTest(args):
                proc = self.c.run(*args)
                self.assertEqual(proc.returncode, 2, proc.stderr)
        for sha in ("A" * 40, "a" * 39, "a" * 41, "g" * 40, ""):
            with self.subTest(sha):
                self.assertEqual(self.c.run(*ARGS, "--dry-run", expect=sha).returncode, 2)
        self.assertEqual(self.c.run(*ARGS, "--dry-run", expect=False).returncode, 2)
        self.assertEqual(self.c.calls(), [])
        longest = [x if x != ASSISTANT else "a" * 39 for x in ARGS]
        self.assertEqual(self.c.run(*longest, "--dry-run").returncode, 0)

    def test_owner_and_assistant_are_two_accounts(self):
        files = self.c.key_files()
        for assistant in (OWNER, OWNER.upper(), OWNER.capitalize()):
            for more in ([], ["--dry-run"], ["--phase", "audit"], secret_args(files)):
                with self.subTest(assistant=assistant, more=more[:2]):
                    proc = self.c.run("--owner", OWNER, "--assistant", assistant, "--release-app-id", "1", *more)
                    self.assertEqual(proc.returncode, 2, proc.stderr)
                    self.assertIn("--owner and --assistant", proc.stderr.split("usage:")[0])
        self.assertEqual(self.c.calls(), [])

    def test_readme_commands_run(self):
        """README actions 8 and 9 use the script's own flags (run here as dry runs)."""
        with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as f:
            readme = f.read()
        lines = re.findall(r"`\./setup/owner-setup\.sh ([^`]+)`", readme)
        self.assertEqual(len(lines), 2)
        files = self.c.key_files()
        subst = {"<main's commit from github.com>": self.c.head, "<same>": self.c.head, "<assistant>": ASSISTANT,
                 "<App ID>": "1", "~/Desktop/devid.p12": files[0], "~/Downloads/AuthKey_<ID>.p8": files[1],
                 "~/Downloads/<file>.pem": files[2]}
        for text in lines:
            with self.subTest(text[:30]):
                for k, v in subst.items():
                    text = text.replace(k, v)
                proc = self.c.run(*text.split(), "--dry-run", expect=False)
                self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("\n## 5. When something fails\n", readme)  # tools/release.py points there

    def test_readme_setup_order_and_release_rules(self):
        with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as f:
            sections = re.split(r"(?m)^## ", f.read())
        setup = [s for s in sections if s.startswith("3. One-time setup")][0]
        rows = re.findall(r"(?m)^\| ([0-9]+) \| ([^|]+) \| (.+) \|$", setup)
        self.assertEqual([(int(n), action) for n, action, _ in rows], list(enumerate((
            "Create the assistant's account and sign it in", "Create this repository", "Create the release App",
            "Create the notary key", "Keep the claude App out of new repositories", "Export the signing identity",
            "Merge the first content", "Run the setup", "Store the secrets", "Check the two environments",
            "Remove your credentials from the assistant's machines"), 1)))
        how = {int(n): text for n, _, text in rows}
        self.assertNotIn("pull request", how[3])
        self.assertIn("opens the pull request", how[4])
        self.assertIn("Approve and run", how[7])
        for text in ("`gh auth switch -u <assistant>`", "`gh api user -q .login`"):
            self.assertIn(text, how[9])
            self.assertNotIn(text, how[8])
        self.assertIn("self-review", setup.split("\n| 11 |")[1])
        self.assertIn("-s workflow ", how[1])
        self.assertIn("workflow scope", how[1])
        self.assertIn("must show your own account", how[8])
        self.assertIn("The assistant accepts these invitations after action 9", how[8])
        self.assertNotIn("tell the assistant", how[8])
        self.assertIn("accepts the invitations of action 8, the organization's last", how[9])
        self.assertLess(how[9].index("`gh auth switch -u <assistant>`"), how[9].index("accepts the invitations"))
        self.assertIn("tried on the file before anything is stored", how[9])
        self.assertRegex(how[9], r"store one key again later, give only that file")
        self.assertIn('"Allow administrators to bypass', how[10])  # the audit's text names action 10
        renewal = " ".join([s for s in sections if s.startswith("9. Certificate renewal")][0].split())
        self.assertRegex(renewal, r"action 9 again, from a fresh clone and [^;]*, with only `--p12`")
        self.assertLess(renewal.index("`pins.json`"), renewal.index("`--p12`"))  # the p12 is checked against the pin
        release = [s for s in sections if s.startswith("4. Each release")][0]
        for text in ("exactly R and C", "cancelled run is refused", "tip of the Core's release branch",
                     "Neither branch moves until ship is done"):
            self.assertIn(text, release)

    def test_no_names_of_the_owners_machines(self):
        paths = [os.path.join(ROOT, "README.md")]
        for top, dirs, names in os.walk(SETUP):
            dirs[:] = [d for d in dirs if d != "__pycache__"]
            paths += [os.path.join(top, n) for n in names]
        self.assertGreater(len(paths), 20)
        for path in paths:
            with self.subTest(os.path.relpath(path, ROOT)):
                self.assertEqual(re.findall(r"(?i)imac|mac\s+mini|ubuntu|windows\s+pc", read(path).decode()), [])

    def test_help(self):
        for flag in ("-h", "--help"):
            proc = self.c.run(flag, expect=False)
            self.assertEqual(proc.returncode, 0)
            self.assertTrue(proc.stdout.startswith("usage: owner-setup.sh --expect-commit SHA"))

    def sent(self) -> list:
        """(method, path) of the requests that change something, in order."""
        out = []
        for c in self.c.calls():
            if c[:2] == ["gh", "api"] and "--method" in c and c[c.index("--method") + 1] != "GET":
                out.append((c[c.index("--method") + 1], c[-1]))
        return out

    def test_apply_asks_on_the_terminal(self):
        self.c.logged_in()
        proc = self.c.run(*ARGS)  # no terminal: nothing is applied
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("nothing done", proc.stdout)
        self.assertIn('"id": %d' % OWNER_ID, proc.stdout)
        for typed in (b"n\n", b"yes\n", b"Y\n", b"\n"):
            with self.subTest(typed):
                proc, _ = self.c.run_tty(*ARGS, typed=typed)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertTrue(proc.stdout.endswith("nothing done\n"))
        self.assertEqual(self.sent(), [])

    def test_apply_yes_sends_every_request_then_audits(self):
        self.c.logged_in()
        for repo in (REL, APP):
            self.c.api("repos/%s/rulesets?includes_parents=false" % repo, [[]])
        for env in ("1-sign-rc", "2-ship-to-all-users"):
            self.c.api("repos/%s/environments/%s/deployment-branch-policies" % (REL, env),
                       [{"total_count": 1, "branch_policies": [{"id": 9, "name": "release-*", "type": "branch"}]}])
        self.c.api("repos/%s/environments/1-sign-rc" % REL, {"protection_rules": [], "can_admins_bypass": True})
        proc, _ = self.c.run_tty(*ARGS, typed=b"y\n")
        self.assertEqual(proc.returncode, 1, proc.stderr)  # the fake gh has almost no settings to audit
        want = []
        for _, req in setuplib.requests(VALUES):
            if req["idempotent"] == "only-policy":
                want.append(("DELETE", req["path"] + "/9"))
            want.append((req["method"], req["path"]))
        self.assertEqual(self.sent(), want)
        self.assertEqual(want[-1], ("PUT", "repos/%s/collaborators/%s" % (REL, ASSISTANT)))
        bodies = [json.loads(c[1]) for c in self.c.calls() if c[0] == "gh-stdin"]
        self.assertEqual([b["reviewers"] for b in bodies if "reviewers" in b], [[{"type": "User", "id": OWNER_ID}]] * 2)
        self.assertIn("-- audit\n", proc.stdout)
        self.assertIn("FAIL rel-repository cannot read repos/%s (HTTP 404)" % REL, proc.stdout)
        self.assertIn("\ncheck by hand:\nUNVERIFIABLE 1-sign-rc-admin-bypass", proc.stdout)

    def secrets(self, files, typed, env=None, given=(0, 1, 2)):
        self.c.logged_in()
        return self.c.run_tty(*ARGS, *secret_args(files, given), typed=typed, env=env)

    def assert_no_value_in_argv(self, values):
        for entry in self.c.entries():
            if entry[0] == "gh-stdin":
                continue
            for v in values:
                self.assertFalse(any(v in a for a in entry), "a secret reached argv: %s" % entry[:3])
        python = read(self.c.python_log).decode()
        self.assertIn("setuplib.py validate", python)
        for v in values:
            self.assertNotIn(v, python)

    def test_secrets_from_keychain(self):
        files = self.c.key_files()
        proc, _ = self.secrets(files, PASSWORD.encode() + b"\n", env={"FAKE_KEYCHAIN_KEY": KEYCHAIN_KEY})
        self.assertEqual(proc.returncode, 0, proc.stderr)
        sets = [c for c in self.c.calls() if c[:3] == ["gh", "secret", "set"]]
        self.assertEqual([(c[3], c[5]) for c in sets], SECRET_ORDER)
        self.assertEqual(sets, [["gh", "secret", "set", name, "--env", env, "-R", REL] for name, env in SECRET_ORDER])
        values = [c[1] for c in self.c.calls() if c[0] == "gh-stdin"]
        self.assertEqual(len(values), 5)
        self.assertEqual(base64.b64decode(values[0]), self.c.p12)
        self.assertEqual(values[1], PASSWORD)
        self.assertEqual(base64.b64decode(values[2]), P8)
        self.assertEqual(values[3], PEM.decode())
        self.assertEqual(values[4], KEYCHAIN_KEY + "\n")  # gh trims the trailing newline
        self.assert_no_value_in_argv([PASSWORD, KEYCHAIN_KEY] + [v.strip()[:40] for v in values])
        for text in (proc.stdout, proc.stderr):  # (the pty echoes what the test types before read -s runs)
            for v in (PASSWORD, KEYCHAIN_KEY, values[0][:20], "not a key"):
                self.assertNotIn(v, text)
        self.assertEqual(self.c.files_with(PASSWORD.encode()), [])
        self.assertIn("setuplib.py check-p12 --p12 " + files[0], read(self.c.python_log).decode())
        self.assertEqual([x for x in proc.stdout.splitlines() if x.startswith("set ")],
                         ["set %s in %s" % x for x in SECRET_ORDER])
        self.assertFalse(any(os.path.exists(f) for f in files))
        with open(self.c.rm_log) as f:
            self.assertEqual(f.read(), "-P -- %s\n" % " ".join(files))

    def test_secrets_of_the_given_files_only(self):
        self.c.logged_in()
        for given in SUBSETS[:-1]:
            with self.subTest(given):
                self.c.forget()
                files = self.c.key_files()
                env = {"FAKE_KEYCHAIN_KEY": KEYCHAIN_KEY}
                if 0 in given:
                    proc, _ = self.secrets(files, PASSWORD.encode() + b"\n", env=env, given=given)
                else:  # no terminal at all: nothing may be asked
                    proc = self.c.run(*ARGS, *secret_args(files, given), env=env)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertEqual(self.c.sets(), [x for i in given for x in FILE_SECRETS[i]])
                values = dict(zip([name for name, _ in self.c.sets()],
                                  [c[1] for c in self.c.calls() if c[0] == "gh-stdin"]))
                want = {"DEVID_P12_PASSWORD": PASSWORD, "RELEASE_APP_PRIVATE_KEY": PEM.decode(),
                        "UPDATE_MANIFEST_KEY": KEYCHAIN_KEY + "\n"}
                for name, value in values.items():
                    if name in want:
                        self.assertEqual(value, want[name], name)
                    else:
                        self.assertEqual(base64.b64decode(value), self.c.p12 if name == "DEVID_P12_BASE64" else P8)
                self.assertEqual("Password of the .p12 file" in proc.stderr, 0 in given)
                self.assertEqual("check-p12" in read(self.c.python_log).decode(), 0 in given)
                self.assertEqual(any(c[0] == "security" for c in self.c.calls()), 2 in given)
                self.assertEqual([os.path.exists(f) for f in files], [i not in given for i in range(3)])
                self.assertEqual(read(self.c.rm_log).decode(), "-P -- %s\n" % " ".join(files[i] for i in given))

    def test_p12_password_keeps_its_spaces(self):
        files = self.c.key_files()
        shutil.copyfile(self.ids.spaced, files[0])
        proc, _ = self.secrets(files, SPACED.encode() + b"\n", given=(0,))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(self.c.sets(), FILE_SECRETS[0])
        self.assertEqual([c[1] for c in self.c.calls() if c[0] == "gh-stdin"][1], SPACED)
        self.assertFalse(os.path.exists(files[0]))
        for typed in (SPACED.strip(), SPACED.lstrip(), SPACED.rstrip()):
            with self.subTest(typed):
                self.c.forget()
                shutil.copyfile(self.ids.spaced, files[0])
                proc, _ = self.secrets(files, typed.encode() + b"\n", given=(0,))
                self.assertEqual(proc.returncode, 1, proc.stderr)
                self.assertIn("password does not open", proc.stderr)
                self.assertEqual(self.c.sets(), [])
                self.assertTrue(os.path.exists(files[0]))

    def test_p12_is_tried_before_anything_is_stored(self):
        self.c.logged_in()
        for label, p12, typed, text in (
                ("wrong password", self.ids.good, PASSWORD + "x", "password does not open"),
                ("capitals", self.ids.good, PASSWORD.upper(), "password does not open"),
                ("no private key", self.ids.no_key, PASSWORD, "no private key"),
                ("another certificate", self.ids.other, PASSWORD, "another certificate"),
                *((label, p12, PASSWORD, "more than one identity") for label, p12 in self.ids.too_many.items())):
            for given in ((0,), (0, 1, 2)):
                with self.subTest(label, given=given):
                    self.c.forget()
                    files = self.c.key_files()
                    shutil.copyfile(p12, files[0])
                    proc, _ = self.secrets(files, typed.encode() + b"\n", env={"FAKE_KEYCHAIN_KEY": KEYCHAIN_KEY},
                                           given=given)
                    self.assertEqual(proc.returncode, 1, proc.stderr)
                    self.assertIn(text, proc.stderr)
                    self.assertNotIn("Traceback", proc.stderr)
                    self.assertEqual(self.c.sets(), [])
                    self.assertTrue(all(os.path.exists(f) for f in files))
                    self.assertFalse(os.path.exists(self.c.rm_log))
                    self.assert_no_value_in_argv([typed])
                    self.assertNotIn(typed, proc.stdout + proc.stderr)
                    self.assertEqual(self.c.files_with(typed.encode()), [])

    def test_secrets_manifest_key_from_the_terminal(self):
        files = self.c.key_files()
        proc, _ = self.secrets(files, ("%s\n%s\n" % (PASSWORD, TTY_KEY)).encode())
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("not in the login keychain", proc.stdout)
        values = [c[1] for c in self.c.calls() if c[0] == "gh-stdin"]
        self.assertEqual(values[1], PASSWORD)
        self.assertEqual(values[4], TTY_KEY)
        self.assert_no_value_in_argv([PASSWORD, TTY_KEY])
        self.assertNotIn(TTY_KEY, proc.stdout + proc.stderr)
        self.assertFalse(any(os.path.exists(f) for f in files))

    def test_failed_set_keeps_the_files(self):
        files = self.c.key_files()
        for n in range(1, 6):  # gh calls 1 and 2 are the login checks; 3..7 the five sets
            with self.subTest(n):
                proc, _ = self.secrets(files, PASSWORD.encode() + b"\n",
                                       env={"FAKE_KEYCHAIN_KEY": KEYCHAIN_KEY, "FAKE_FAIL": "gh:%d" % (n + 2),
                                            "FAKE_STATE": os.path.join(self.c.tmp, "state-%d" % n)})
                self.assertEqual(proc.returncode, 1, proc.stderr)
                self.assertIn("gh secret set %s failed; no file was deleted" % SECRET_ORDER[n - 1][0], proc.stderr)
                self.assertTrue(all(os.path.exists(f) for f in files))
                self.assertFalse(os.path.exists(self.c.rm_log))
        for i, wanted in enumerate(FILE_SECRETS):  # one file alone: its last secret fails
            with self.subTest(FILE_FLAGS[i]):
                self.c.forget()
                proc, _ = self.secrets(files, PASSWORD.encode() + b"\n", given=(i,), env={
                    "FAKE_KEYCHAIN_KEY": KEYCHAIN_KEY, "FAKE_FAIL": "gh:%d" % (len(wanted) + 2)})
                self.assertEqual(proc.returncode, 1, proc.stderr)
                self.assertIn("gh secret set %s failed; no file was deleted" % wanted[-1][0], proc.stderr)
                self.assertTrue(all(os.path.exists(f) for f in files))
                self.assertFalse(os.path.exists(self.c.rm_log))

    def test_secrets_refusals(self):
        files = self.c.key_files()
        self.c.logged_in()
        proc = self.c.run(*ARGS, *secret_args(files), env={"FAKE_KEYCHAIN_KEY": KEYCHAIN_KEY})
        self.assertEqual(proc.returncode, 1)  # no terminal for the password
        self.assertIn("cannot read the p12 password", proc.stderr)
        proc, _ = self.secrets(files, b"\n", env={"FAKE_KEYCHAIN_KEY": KEYCHAIN_KEY})
        self.assertEqual(proc.returncode, 1)
        self.assertIn("the p12 password is empty", proc.stderr)
        proc, _ = self.secrets(files, PASSWORD.encode() + b"\n", env={"FAKE_KEYCHAIN_KEY": ""})
        self.assertEqual(proc.returncode, 1)
        self.assertIn("the manifest key in the login keychain is empty", proc.stderr)
        proc, _ = self.secrets(files, PASSWORD.encode() + b"\n\n")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("the manifest key is empty", proc.stderr)
        self.assertEqual([c for c in self.c.calls() if c[:3] == ["gh", "secret", "set"]], [])
        self.assertTrue(all(os.path.exists(f) for f in files))

    def test_secret_file_checks(self):
        files = self.c.key_files()
        link = os.path.join(self.c.keys, "link.p12")
        os.symlink(files[0], link)
        empty = os.path.join(self.c.keys, "empty.p12")
        open(empty, "w").close()
        big = os.path.join(self.c.keys, "big.p8")
        with open(big, "wb") as f:
            f.write(b"-----BEGIN" + b"x" * 65536)
        bad_pem = os.path.join(self.c.keys, "bad.pem")
        with open(bad_pem, "wb") as f:
            f.write(b"MIIB not a pem\n")
        for label, swap in (("missing", (0, os.path.join(self.c.keys, "none.p12"))), ("link", (0, link)),
                            ("empty", (0, empty)), ("over 64 KiB", (1, big)), ("pem without BEGIN", (2, bad_pem)),
                            ("p8 without BEGIN", (1, bad_pem)), ("a folder", (0, self.c.keys)),
                            ("same file twice", (1, files[2]))):
            with self.subTest(label):
                args = list(files)
                args[swap[0]] = swap[1]
                proc = self.c.run(*ARGS, *secret_args(args), "--dry-run")
                self.assertEqual(proc.returncode, 2, proc.stderr)
        self.assertEqual(self.c.calls(), [])


class CheckP12(unittest.TestCase):
    """setuplib.check_p12 with this machine's /usr/bin/openssl."""

    @classmethod
    def setUpClass(cls):
        cls.ids = Identities()
        cls.addClassCleanup(cls.ids.close)

    def check(self, p12, password, sha1=None) -> tuple:
        """(the Stop or None, what was printed, the calls of subprocess.run)."""
        pins = os.path.join(self.ids.tmp, "pins.json")
        with open(pins, "w", encoding="utf-8") as f:
            json.dump({"developer_id_cert_sha1": sha1 or self.ids.sha1}, f)
        out, stop = io.StringIO(), None
        with mock.patch.object(setuplib, "PINS", pins), contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(out), \
                mock.patch.object(setuplib.subprocess, "run", wraps=subprocess.run) as run:
            try:
                setuplib.check_p12(p12, password)
            except setuplib.Stop as e:
                stop = e
        return stop, out.getvalue(), run.call_args_list

    def test_the_pinned_identity_passes(self):
        for sha1 in (self.ids.sha1, self.ids.sha1.lower()):
            stop, printed, calls = self.check(self.ids.good, PASSWORD.encode(), sha1)
            self.assertIsNone(stop, stop and stop.message)
            self.assertEqual(printed, "")
            self.assertTrue(calls)
            for call in calls:
                self.assertEqual(call.args[0][0], OPENSSL)
                self.assertFalse(any(PASSWORD in a for a in call.args[0]), "the password reached argv")
                self.assertIsNone(call.kwargs.get("env"))

    def test_one_identity_with_more_around_it_passes(self):
        self.assertIn(b"friendlyName", self.shown(self.ids.named))
        for path in self.ids.with_ca:
            self.assertEqual(self.shown(path).count(b"-----BEGIN CERTIFICATE-----"), 2)
        for path in (self.ids.joined, self.ids.named, *self.ids.with_ca):
            for end in (b"", b"\n"):  # owner-setup.sh sends the password without a newline
                with self.subTest(os.path.basename(path), end=end):
                    stop, printed, _ = self.check(path, PASSWORD.encode() + end)
                    self.assertIsNone(stop, stop and stop.message)
                    self.assertEqual(printed, "")

    def shown(self, path) -> bytes:
        return subprocess.run([OPENSSL, "pkcs12", "-in", path, "-passin", "pass:" + PASSWORD, "-nodes"], check=True,
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL).stdout

    def test_more_than_one_identity_is_refused(self):
        for label, path in self.ids.too_many.items():
            with self.subTest(label):
                shown = self.shown(path)  # the file is what its label says
                self.assertEqual((shown.count(b"-----BEGIN CERTIFICATE-----"), len(re.findall(
                    rb"-----BEGIN (?:RSA )?PRIVATE KEY-----", shown))),
                    (1 if "keys" in label else 2, 1 if "certificates" in label else 2))
                stop, printed, _ = self.check(path, PASSWORD.encode())
                self.assertIsNotNone(stop, "accepted")
                self.assertEqual(stop.code, 1)
                self.assertIn("more than one identity", stop.message)
                self.assertNotIn(PASSWORD, stop.message + printed)

    def test_refusals(self):
        junk = os.path.join(self.ids.tmp, "junk.p12")
        with open(junk, "wb") as f:
            f.write(b"\x30\x82\x01\x00 not a p12 \x00\xff")
        good, word = self.ids.good, PASSWORD.encode()
        for label, p12, password, sha1, text in (
                ("wrong password", good, b"wrong", None, "password does not open"),
                ("no password", good, b"", None, "password does not open"),
                ("one more character", good, word + b" ", None, "password does not open"),
                ("not a p12", junk, word, None, "does not open"),
                ("no private key", self.ids.no_key, word, None, "no private key"),
                ("another certificate", self.ids.other, word, None, "another certificate"),
                ("another pin", good, word, "0" * 40, "another certificate")):
            with self.subTest(label):
                stop, printed, _ = self.check(p12, password, sha1)
                self.assertIsNotNone(stop, "accepted")
                self.assertEqual(stop.code, 1)
                self.assertIn(text, stop.message)
                self.assertNotIn(PASSWORD, stop.message + printed)


class Requests(unittest.TestCase):
    def test_order_and_targets(self):
        got = [(r["method"], r["path"]) for _, r in setuplib.requests(VALUES)]
        rel, app = "repos/" + REL, "repos/" + APP
        want = [("PATCH", rel), ("PUT", rel + "/actions/permissions"),
                ("PUT", rel + "/actions/permissions/selected-actions"), ("PUT", rel + "/actions/permissions/workflow"),
                ("PUT", rel + "/actions/permissions/fork-pr-contributor-approval"), ("POST", rel + "/rulesets"),
                ("POST", rel + "/rulesets"), ("PUT", rel + "/environments/1-sign-rc"),
                ("POST", rel + "/environments/1-sign-rc/deployment-branch-policies"),
                ("PUT", rel + "/environments/2-ship-to-all-users"),
                ("POST", rel + "/environments/2-ship-to-all-users/deployment-branch-policies"),
                ("PUT", app + "/immutable-releases"), ("POST", app + "/rulesets"),
                ("PUT", "orgs/MicroZ-LLC/memberships/" + ASSISTANT)]
        want += [("PUT", "repos/MicroZ-LLC/%s/collaborators/%s" % (r, ASSISTANT)) for r in (
            "AllInOneIME", "AllInOneIME-Core", "AllInOneIME-languages", "AllInOneIME-plugins", "AllInOneIME-site",
            "AllInOneIME-Windows", "AllInOneIME-release")]
        self.assertEqual(got, want)
        text = json.dumps([r for _, r in setuplib.requests(VALUES)])
        for word in ("can_admins_bypass", "Quality gate", "sandbox", "release-publish", "SHIP_MIN_DELAY",
                     "members_can_create", "environments/production"):
            self.assertNotIn(word, text)

    def test_bodies(self):
        reqs = dict(setuplib.requests(VALUES))
        for env in ("1-sign-rc", "2-ship-to-all-users"):
            self.assertEqual(reqs["rel-environment-" + env]["body"], {
                "wait_timer": 0, "prevent_self_review": True, "reviewers": [{"type": "User", "id": OWNER_ID}],
                "deployment_branch_policy": {"protected_branches": False, "custom_branch_policies": True}})
            self.assertEqual(reqs["rel-branch-policy-" + env]["body"], {"name": "main", "type": "branch"})
        self.assertEqual(reqs["app-ruleset-tags"]["body"], {
            "name": "Tags", "target": "tag", "enforcement": "active",
            "conditions": {"ref_name": {"include": ["~ALL"], "exclude": []}}, "rules": [{"type": "creation"}],
            "bypass_actors": [{"actor_id": 1, "actor_type": "Integration", "bypass_mode": "always"},
                              {"actor_id": 5, "actor_type": "RepositoryRole", "bypass_mode": "always"}]})
        self.assertEqual(reqs["rel-ruleset-main"]["body"]["bypass_actors"],
                         [{"actor_id": 5, "actor_type": "RepositoryRole", "bypass_mode": "always"}])
        self.assertEqual(reqs["rel-ruleset-no-tags"]["body"]["bypass_actors"], [])
        self.assertIsNone(reqs["app-immutable-releases"]["body"])
        self.assertEqual(reqs["org-membership-assistant"]["body"], {"role": "member"})

    def test_dry_run_owner_id_prints_bare(self):
        reqs = dict(setuplib.requests(dict(VALUES, owner_id=None)))
        self.assertIn('"id": <owner id>}', setuplib.line(reqs["rel-environment-1-sign-rc"]))

    def test_malformed_request_files(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp)
        path = os.path.join(tmp, "10-x.json")
        for text in ('{"method": "PUT", "path": "x/@@OTHER@@", "body": null, "idempotent": "put"}',
                     '{"method": "PUT", "path": "x", "body": null, "idempotent": "skip-if-exists"}',
                     '{"method": "PUT", "path": "x", "body": {"name": "a"}, "idempotent": "by-name"}',
                     '{"method": "PUT", "path": "x", "body": null, "idempotent": "put", "extra": 1}'):
            with self.subTest(text):
                with open(path, "w") as f:
                    f.write(text)
                with self.assertRaises(setuplib.Stop):
                    setuplib.render(path, VALUES)


def rule_set(rid, body, source=REL, source_type="Repository"):
    return dict(copy.deepcopy(body), id=rid, source=source, source_type=source_type)


class FakeGitHub:
    """An in-memory model of the settings endpoints owner-setup.sh writes and audit.py reads (shapes modelled on the
    REST docs; checked on GitHub by the owner's first run)."""

    def __init__(self):
        self.calls: list = []
        self.fail: dict = {}  # (method, path) -> HTTP status
        self.next_id = 100
        self.objects: dict = {"repos/" + REL: {"visibility": "public", "private": False, "has_issues": True,
                                               "has_wiki": True, "has_projects": True, "name": "AllInOneIME-release"}}
        self.rulesets: dict = {}  # repo -> [ruleset]
        self.parent_rulesets: list = []  # organization rulesets that also apply to REL
        self.environments: dict = {}  # name -> PUT body
        # The switch "Allow administrators to bypass configured protection rules": on in a new environment, and
        # turned off by hand (README action 10). None: GitHub does not send the field.
        self.admins_bypass = {"1-sign-rc": True, "2-ship-to-all-users": True}
        self.policies: dict = {}  # policies path -> [{"id", "name", "type"}]
        self.names: dict = {}  # listing path -> (key, [names])
        self.collaborators = {OWNER: "admin"}
        self.invitations: dict = {}
        self.member = False  # the assistant has accepted the org invitation
        self.runner_groups = [{"id": 1, "name": "Default", "visibility": "all", "allows_public_repositories": False,
                               "default": True},
                              {"id": 2, "name": "mac mini", "visibility": "selected",
                               "allows_public_repositories": False, "repos": [APP, "MicroZ-LLC/AllInOneIME-Core"]}]
        self.installations = [
            {"id": 11, "app_id": 900, "app_slug": "claude", "repository_selection": "selected",
             "permissions": {"contents": "write", "metadata": "read"}, "repos": [APP, "MicroZ-LLC/AllInOneIME-Core"]},
            {"id": 12, "app_id": 1, "app_slug": "allinoneime-release", "repository_selection": "selected",
             "permissions": {"contents": "write", "workflows": "write", "metadata": "read"}, "repos": [APP]}]
        for env, names in audit.ENV_SECRETS.items():
            base = "repos/%s/environments/%s" % (REL, env)
            self.names[base + "/secrets"] = ("secrets", list(names))
            self.names[base + "/variables"] = ("variables", [])
        for path, key in (("actions/secrets", "secrets"), ("actions/variables", "variables"),
                          ("actions/organization-secrets", "secrets"), ("actions/organization-variables", "variables"),
                          ("actions/runners", "runners")):
            self.names["repos/%s/%s" % (REL, path)] = (key, [])

    def new_id(self) -> int:
        self.next_id += 1
        return self.next_id

    def __call__(self, method, path, body=None):
        self.calls.append((method, path))
        if (method, path) in self.fail:
            return self.fail[(method, path)], None
        body = copy.deepcopy(body)
        m = re.fullmatch(r"repos/([^/]+/[^/]+)/rulesets(\?includes_parents=false)?(?:/(\d+))?", path)
        if m:
            return self.ruleset(method, m.group(1), bool(m.group(2)), m.group(3) and int(m.group(3)), body)
        m = re.fullmatch(r"repos/%s/environments/([^/]+)(/deployment-branch-policies(?:/(\d+))?)?" % REL, path)
        if m:
            return self.environment(method, path, m.group(1), m.group(2), m.group(3) and int(m.group(3)), body)
        if method == "GET" and path in self.names:
            key, names = self.names[path]
            return 200, {"total_count": len(names), key: [{"name": n} for n in names]}
        m = re.fullmatch(r"repos/MicroZ-LLC/([^/]+)/collaborators/([^/]+)", path)
        if m and method == "PUT":
            if m.group(1) == "AllInOneIME-release":
                if self.member:
                    self.collaborators[m.group(2)] = "write"
                else:
                    self.invitations[m.group(2)] = "write"
            return 201, {}
        if method == "GET" and path == "repos/%s/collaborators?affiliation=all" % REL:
            return 200, [{"login": k, "role_name": v} for k, v in self.collaborators.items()]
        if method == "GET" and path == "repos/%s/invitations" % REL:
            return 200, [{"id": 1, "invitee": {"login": k}, "permissions": v} for k, v in self.invitations.items()]
        m = re.fullmatch(r"orgs/MicroZ-LLC/memberships/([^/]+)", path)
        if m:
            if method == "PUT":
                self.objects[path] = {"state": "active" if self.member else "pending", "role": body["role"]}
                return 200, {}
            return (200, self.objects[path]) if path in self.objects else (404, None)
        if path == "repos/%s/immutable-releases" % APP:
            if method == "PUT":
                self.objects[path] = {"enabled": True, "enforced_by_owner": False}
                return 204, None
            return (200, self.objects[path]) if path in self.objects else (404, None)
        if path == "orgs/MicroZ-LLC/actions/runner-groups":
            return 200, {"total_count": len(self.runner_groups),
                         "runner_groups": [{k: v for k, v in g.items() if k != "repos"} for g in self.runner_groups]}
        m = re.fullmatch(r"orgs/MicroZ-LLC/actions/runner-groups/(\d+)/repositories", path)
        if m:
            g = [g for g in self.runner_groups if g["id"] == int(m.group(1))][0]
            return 200, {"total_count": len(g.get("repos", [])), "repositories": [{"full_name": r} for r in
                                                                                   g.get("repos", [])]}
        if path == "orgs/MicroZ-LLC/installations":
            return 200, {"total_count": len(self.installations),
                         "installations": [{k: v for k, v in i.items() if k != "repos"} for i in self.installations]}
        m = re.fullmatch(r"user/installations/(\d+)/repositories", path)
        if m:
            inst = [i for i in self.installations if i["id"] == int(m.group(1))][0]
            return 200, {"total_count": len(inst["repos"]), "repositories": [{"full_name": r} for r in inst["repos"]]}
        if method in ("PUT", "PATCH"):
            self.objects.setdefault(path, {"url": "https://api.github.com/" + path}).update(body)
            return 200, {}
        if method == "GET" and path in self.objects:
            return 200, copy.deepcopy(self.objects[path])
        return 404, None

    def ruleset(self, method, repo, own_only, rid, body):
        sets = self.rulesets.setdefault(repo, [])
        if method == "GET" and rid is None:
            listed = sets + ([] if own_only or repo != REL else self.parent_rulesets)
            return 200, [{k: x[k] for k in ("id", "name", "source", "source_type", "enforcement")} for x in listed]
        hit = [x for x in sets if x["id"] == rid]
        if method == "GET":
            return (200, copy.deepcopy(hit[0])) if hit else (404, None)
        if method == "POST":
            sets.append(rule_set(self.new_id(), body, repo))
            return 201, {}
        if method == "PUT" and hit:
            hit[0].clear()
            hit[0].update(rule_set(rid, body, repo))
            return 200, {}
        return 404, None

    def environment(self, method, path, env, policies, pid, body):
        if policies:
            base = "repos/%s/environments/%s/deployment-branch-policies" % (REL, env)
            items = self.policies.setdefault(base, [])
            if method == "GET":
                return 200, {"total_count": len(items), "branch_policies": copy.deepcopy(items)}
            if method == "POST":
                items.append(dict(body, id=self.new_id()))
                return 201, {}
            if method == "DELETE":
                self.policies[base] = [x for x in items if x["id"] != pid]
                return 204, None
            return 404, None
        if method == "PUT":
            self.environments[env] = body
            return 200, {}
        b = self.environments.get(env)
        if b is None:
            return 404, None
        rules = [{"id": 1, "type": "wait_timer", "wait_timer": b["wait_timer"]}]
        if b.get("reviewers"):
            rules.append({"id": 2, "type": "required_reviewers", "prevent_self_review": b["prevent_self_review"],
                          "reviewers": [{"type": r["type"], "reviewer": {"id": r["id"], "login": "x"}}
                                        for r in b["reviewers"]]})
        rules.append({"id": 3, "type": "branch_policy"})
        switch = self.admins_bypass[env]
        return 200, dict({"id": 7, "name": env, "protection_rules": rules,
                          "deployment_branch_policy": b["deployment_branch_policy"]},
                         **({} if switch is None else {"can_admins_bypass": switch}))


def apply_all(api) -> None:
    for _, req in setuplib.requests(VALUES):
        setuplib.apply(req, api)


def run_audit(api, pending=False) -> tuple:
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = audit.Audit(api, VALUES, OWNER, pending).run()
    return code, out.getvalue()


def verdicts(text: str) -> dict:
    """item -> verdict, from the item lines before "check by hand"."""
    head = text.split("check by hand:")[0]
    return {m.group(2): m.group(1) for m in re.finditer(r"^(PASS|FAIL|UNVERIFIABLE) (\S+) ", head, re.M)}


def healthy() -> FakeGitHub:
    """Every setup action is done, action 10 too."""
    api = FakeGitHub()
    apply_all(api)
    api.admins_bypass = dict.fromkeys(api.admins_bypass, False)
    return api


ADMIN_BYPASS = {"1-sign-rc-admin-bypass", "2-ship-to-all-users-admin-bypass"}


class Apply(unittest.TestCase):
    def test_apply_twice_is_idempotent(self):
        api = FakeGitHub()
        api.policies["repos/%s/environments/1-sign-rc/deployment-branch-policies" % REL] = [
            {"id": 1, "name": "release-*", "type": "branch"}, {"id": 2, "name": "main", "type": "tag"},
            {"id": 3, "name": "main", "type": "branch"}, {"id": 4, "name": "main", "type": "branch"}]
        apply_all(api)
        self.assertEqual([c for c in api.calls if c[0] == "DELETE"], [
            ("DELETE", "repos/%s/environments/1-sign-rc/deployment-branch-policies/%d" % (REL, n)) for n in (1, 2, 4)])
        self.assertEqual(len([c for c in api.calls if c[0] == "POST"]), 4)  # 3 rulesets, 1 missing policy
        api.calls.clear()
        apply_all(api)
        self.assertEqual([c for c in api.calls if c[0] in ("POST", "DELETE")], [])
        self.assertEqual(sorted(x["name"] for x in api.rulesets[REL]), ["No tags", "main"])
        for env in ("1-sign-rc", "2-ship-to-all-users"):
            self.assertEqual([(x["name"], x["type"]) for x in api.policies[
                "repos/%s/environments/%s/deployment-branch-policies" % (REL, env)]], [("main", "branch")])

    def test_ruleset_by_name(self):
        api = FakeGitHub()
        api.rulesets[REL] = [rule_set(7, {"name": "main", "target": "branch", "enforcement": "disabled"})]
        api.parent_rulesets = [rule_set(8, {"name": "No tags", "enforcement": "active"}, "MicroZ-LLC", "Organization")]
        reqs = dict(setuplib.requests(VALUES))
        self.assertEqual(setuplib.apply(reqs["rel-ruleset-main"], api)[-1],
                         "-> PUT repos/%s/rulesets/7: done" % REL)
        self.assertEqual(setuplib.apply(reqs["rel-ruleset-no-tags"], api)[-1],
                         "-> POST repos/%s/rulesets: done" % REL)  # the organization's "No tags" is not ours
        api.rulesets[REL].append(rule_set(9, {"name": "main", "enforcement": "active"}))
        with self.assertRaises(setuplib.Stop) as e:
            setuplib.apply(reqs["rel-ruleset-main"], api)
        self.assertEqual(e.exception.code, 3)

    def test_failed_request_stops(self):
        api = FakeGitHub()
        api.fail[("PUT", "repos/%s/environments/1-sign-rc" % REL)] = 422
        with self.assertRaises(setuplib.Stop) as e:
            apply_all(api)
        self.assertEqual(e.exception.code, 1)
        self.assertEqual(api.calls[-1], ("PUT", "repos/%s/environments/1-sign-rc" % REL))
        api = FakeGitHub()
        api.fail[("GET", "repos/%s/environments/1-sign-rc/deployment-branch-policies" % REL)] = 502
        with self.assertRaises(setuplib.Stop):
            apply_all(api)
        self.assertNotIn("POST", [c[0] for c in api.calls if "deployment-branch" in c[1]])


class Audit(unittest.TestCase):
    def test_all_pass(self):
        code, text = run_audit(healthy())
        self.assertEqual(code, 0, text)
        v = verdicts(text)
        self.assertEqual({k for k, x in v.items() if x != "PASS"}, set(), text)
        self.assertEqual(len(v), 35)
        self.assertLess(ADMIN_BYPASS, set(v))
        self.assertIn("PASS rel-collaborators the owner (admin) and microz-assistant (write, invitation pending)", text)
        self.assertNotIn("check by hand:", text)
        self.assertEqual(text.splitlines()[-1], "audit: 35 PASS, 0 FAIL, 0 UNVERIFIABLE")
        api = healthy()
        api.member = True
        api.invitations.clear()
        apply_all(api)
        code, text = run_audit(api)
        self.assertIn("PASS rel-collaborators the owner (admin) and microz-assistant (write)\n", text)
        self.assertIn("PASS org-membership-assistant member (\"active\")", text)

    def test_secrets_pending(self):
        api = healthy()
        for env in audit.ENV_SECRETS:
            api.names["repos/%s/environments/%s/secrets" % (REL, env)] = ("secrets", [])
        self.assertEqual(verdicts(run_audit(api)[1])["1-sign-rc-secrets"], "FAIL")
        code, text = run_audit(api, pending=True)
        self.assertEqual(code, 0, text)
        self.assertIn("PASS 1-sign-rc-secrets no secret yet", text)
        api.names["repos/%s/environments/1-sign-rc/secrets" % REL] = ("secrets", ["DEVID_P12_BASE64"])
        self.assertEqual(verdicts(run_audit(api, pending=True)[1])["1-sign-rc-secrets"], "FAIL")

    def test_admin_bypass(self):
        api = FakeGitHub()
        apply_all(api)  # as `apply` leaves it: the switch is still on, no secret yet
        for env in audit.ENV_SECRETS:
            api.names["repos/%s/environments/%s/secrets" % (REL, env)] = ("secrets", [])
        code, text = run_audit(api, pending=True)
        self.assertEqual(code, 0, text)
        self.assertEqual({k for k, x in verdicts(text).items() if x != "PASS"}, ADMIN_BYPASS, text)
        by_hand = text.split("check by hand:\n")[1].splitlines()
        self.assertEqual({x.split()[1] for x in by_hand[:-1]}, ADMIN_BYPASS)
        self.assertEqual(by_hand[-1], "audit: 33 PASS, 0 FAIL, 2 UNVERIFIABLE")
        for env in audit.ENV_SECRETS:
            for switch, pending, want in ((False, False, "PASS"), (False, True, "PASS"), (True, False, "FAIL"),
                                          (True, True, "UNVERIFIABLE"), (None, False, "UNVERIFIABLE"),
                                          (None, True, "UNVERIFIABLE")):
                with self.subTest(env=env, switch=switch, pending=pending):
                    api = healthy()
                    api.admins_bypass[env] = switch
                    code, text = run_audit(api, pending)
                    self.assertEqual(code, 1 if want == "FAIL" else 0, text)
                    self.assertEqual({k: x for k, x in verdicts(text).items() if x != "PASS"},
                                     {} if want == "PASS" else {env + "-admin-bypass": want}, text)
                    line = [x for x in text.splitlines() if x.split()[1] == env + "-admin-bypass"][0]
                    self.assertEqual("README action 10" in line, want != "PASS", line)
            for switch in (0, "false", []):  # only a real false is off
                with self.subTest(env=env, switch=switch):
                    api = healthy()
                    api.admins_bypass[env] = switch
                    self.assertNotEqual(verdicts(run_audit(api)[1])[env + "-admin-bypass"], "PASS")

    def test_unreadable_app_repositories_name_the_page(self):
        page = "https://github.com/organizations/MicroZ-LLC/settings/installations/%d "
        only_app = r"only (MicroZ-LLC/)?AllInOneIME is selected"
        not_rel = r"(MicroZ-LLC/)?AllInOneIME-release is not in the list"
        for number, slug, wanted, other in ((11, "claude", not_rel, only_app),
                                            (12, "allinoneime-release", only_app, not_rel)):
            for status in (403, 404):
                with self.subTest(slug, status=status):
                    api = healthy()
                    api.fail[("GET", "user/installations/%d/repositories" % number)] = status
                    code, text = run_audit(api)
                    self.assertEqual(code, 0, text)
                    lines = [x for x in text.splitlines() if x.split()[1] == "installation-" + slug]
                    self.assertEqual(len(lines), 2, text)  # the item, and again under "check by hand"
                    for line in lines:
                        self.assertTrue(line.startswith("UNVERIFIABLE "), line)
                        self.assertIn(page % number, line)
                        self.assertRegex(line, wanted)
                        self.assertNotRegex(line, other)
            for status in (401, 410, 500, 502):
                with self.subTest(slug, status=status):
                    api = healthy()
                    api.fail[("GET", "user/installations/%d/repositories" % number)] = status
                    code, text = run_audit(api)
                    self.assertEqual(code, 1, text)
                    self.assertEqual(verdicts(text)["installation-" + slug], "FAIL")

    def test_every_line_to_check_by_hand_names_its_page(self):
        """README action 8 promises it for each UNVERIFIABLE line."""
        apps = r"https://github\.com/organizations/MicroZ-LLC/settings/installations(?![/\w])"

        def by_hand(api, code=0) -> dict:
            got, text = run_audit(api)
            self.assertEqual(got, code, text)
            return {x.split()[1]: x for x in text.split("check by hand:\n")[1].splitlines()[:-1]}

        api = healthy()
        api.parent_rulesets = [rule_set(8, {"name": "Org rules", "enforcement": "active"}, "MicroZ-LLC",
                                        "Organization")]
        lines = by_hand(api)
        self.assertEqual(set(lines), {"rel-other-rulesets"})
        with self.subTest("rel-other-rulesets"):
            self.assertIn("open https://github.com/MicroZ-LLC/AllInOneIME-release/rules and check that none changes "
                          "refs/heads/main or the tags", lines["rel-other-rulesets"])
        for status in (403, 404):
            with self.subTest(status):
                api = healthy()
                api.fail[("GET", "orgs/MicroZ-LLC/installations")] = status
                lines = by_hand(api)
                self.assertEqual(set(lines), {"app-installations", "release-app-installation"})
                for line in lines.values():
                    self.assertRegex(line, apps)
                    self.assertIn("MicroZ-LLC/AllInOneIME-release is in no App's list", line)
                    self.assertRegex(line, r"the release App sees only MicroZ-LLC/AllInOneIME(?![-\w])")
                api = healthy()
                api.fail[("GET", "user/installations/12/repositories")] = status
                lines = by_hand(api)
                self.assertEqual(set(lines), {"installation-allinoneime-release", "release-app-installation"})
                self.assertRegex(lines["release-app-installation"], apps)
                api.installations[1]["permissions"].update(workflows="read")  # a FAIL keeps the page too
                code, text = run_audit(api)
                self.assertEqual(code, 1, text)
                self.assertRegex(text, r"(?m)^FAIL release-app-installation .*" + apps)

    def test_each_failure(self):
        env1, env2 = "repos/%s/environments/1-sign-rc" % REL, "repos/%s/environments/2-ship-to-all-users" % REL
        rel = "repos/" + REL

        def ruleset(api, repo, name):
            return [x for x in api.rulesets[repo] if x["name"] == name][0]

        def reviewers(api, env, **kw):
            api.environments[env].update(kw)

        cases = {
            "rel-repository": [lambda a: a.objects[rel].update(visibility="private", private=True),
                               lambda a: a.objects[rel].update(has_wiki=True)],
            "rel-actions-permissions": [lambda a: a.objects[rel + "/actions/permissions"].update(
                sha_pinning_required=False), lambda a: a.objects[rel + "/actions/permissions"].update(
                allowed_actions="all")],
            "rel-actions-selected-actions": [lambda a: a.objects[rel + "/actions/permissions/selected-actions"].update(
                patterns_allowed=["someone/*"])],
            "rel-actions-workflow": [lambda a: a.objects[rel + "/actions/permissions/workflow"].update(
                can_approve_pull_request_reviews=True)],
            "rel-actions-fork-pr-approval": [lambda a: a.objects[
                rel + "/actions/permissions/fork-pr-contributor-approval"].update(approval_policy="first_time")],
            "rel-ruleset-main": [
                lambda a: ruleset(a, REL, "main")["bypass_actors"].append(
                    {"actor_id": 99, "actor_type": "Integration", "bypass_mode": "always"}),
                lambda a: ruleset(a, REL, "main")["rules"].pop(),
                lambda a: ruleset(a, REL, "main").update(enforcement="evaluate"),
                lambda a: ruleset(a, REL, "main")["conditions"]["ref_name"]["include"].append("refs/heads/x"),
                lambda a: ruleset(a, REL, "main")["conditions"]["ref_name"]["exclude"].append("refs/heads/main"),
                lambda a: ruleset(a, REL, "main")["rules"].__setitem__(0, {
                    "type": "update", "parameters": {"update_allows_fetch_and_merge": True}}),
                lambda a: ruleset(a, REL, "main").pop("bypass_actors"),
                lambda a: a.rulesets[REL].append(rule_set(50, ruleset(a, REL, "main"))),
                lambda a: a.rulesets[REL].remove(ruleset(a, REL, "main"))],
            "rel-ruleset-no-tags": [lambda a: ruleset(a, REL, "No tags").update(target="branch"),
                                    lambda a: ruleset(a, REL, "No tags")["bypass_actors"].append(
                                        {"actor_id": 5, "actor_type": "RepositoryRole", "bypass_mode": "always"})],
            "1-sign-rc-reviewers": [lambda a: reviewers(a, "1-sign-rc", reviewers=[{"type": "User", "id": 1}]),
                                    lambda a: reviewers(a, "1-sign-rc", reviewers=[
                                        {"type": "User", "id": OWNER_ID}, {"type": "Team", "id": 3}]),
                                    lambda a: reviewers(a, "1-sign-rc", reviewers=[]),
                                    lambda a: reviewers(a, "1-sign-rc", prevent_self_review=False)],
            "2-ship-to-all-users-reviewers": [lambda a: reviewers(a, "2-ship-to-all-users", prevent_self_review=False)],
            "1-sign-rc-wait-timer": [lambda a: reviewers(a, "1-sign-rc", wait_timer=5)],
            "2-ship-to-all-users-branch-policy": [
                lambda a: reviewers(a, "2-ship-to-all-users", deployment_branch_policy={
                    "protected_branches": True, "custom_branch_policies": False}),
                lambda a: a.policies[env2 + "/deployment-branch-policies"].append(
                    {"id": 77, "name": "release-*", "type": "branch"}),
                lambda a: a.policies[env2 + "/deployment-branch-policies"][0].update(type="tag"),
                lambda a: a.policies[env2 + "/deployment-branch-policies"].clear()],
            "1-sign-rc-admin-bypass": [lambda a: a.admins_bypass.update({"1-sign-rc": True})],
            "2-ship-to-all-users-admin-bypass": [lambda a: a.admins_bypass.update({"2-ship-to-all-users": True})],
            "1-sign-rc-secrets": [lambda a: a.names[env1 + "/secrets"][1].append("EXTRA"),
                                  lambda a: a.names[env1 + "/secrets"][1].pop()],
            "2-ship-to-all-users-secrets": [lambda a: a.names[env2 + "/secrets"][1].append("DEVID_P12_PASSWORD")],
            "1-sign-rc-variables": [lambda a: a.names[env1 + "/variables"][1].append("SHIP_MIN_DELAY_MINUTES")],
            "rel-secrets": [lambda a: a.names[rel + "/actions/secrets"][1].append("X")],
            "rel-variables": [lambda a: a.names[rel + "/actions/variables"][1].append("X")],
            "rel-org-secrets": [lambda a: a.names[rel + "/actions/organization-secrets"][1].append("X")],
            "rel-org-variables": [lambda a: a.names[rel + "/actions/organization-variables"][1].append("X")],
            "rel-collaborators": [lambda a: a.collaborators.update(someone="read"),
                                  lambda a: a.collaborators.update({OWNER: "maintain"}),
                                  lambda a: a.invitations.update({ASSISTANT: "admin"}),
                                  lambda a: a.invitations.update(someone="write"),
                                  lambda a: a.invitations.clear()],
            "runner-groups": [lambda a: a.runner_groups[0].update(allows_public_repositories=True),
                              lambda a: a.runner_groups[1]["repos"].append(REL),
                              lambda a: a.runner_groups[1].update(visibility="other")],
            "rel-runners": [lambda a: a.names[rel + "/actions/runners"][1].append("mini")],
            "installation-claude": [lambda a: a.installations[0]["repos"].append(REL)],
            "release-app-installation": [lambda a: a.installations[1]["repos"].append("MicroZ-LLC/AllInOneIME-Core"),
                                         lambda a: a.installations[1]["permissions"].update(actions="write"),
                                         lambda a: a.installations[1].update(app_id=2)],
            "app-immutable-releases": [lambda a: a.objects.pop("repos/%s/immutable-releases" % APP)],
            "app-ruleset-tags": [lambda a: ruleset(a, APP, "Tags")["bypass_actors"].pop(0),
                                 lambda a: ruleset(a, APP, "Tags")["rules"].append({"type": "deletion"})],
            "org-membership-assistant": [lambda a: a.objects["orgs/MicroZ-LLC/memberships/" + ASSISTANT].update(
                role="admin")],
        }
        for item, mutations in cases.items():
            for i, mutate in enumerate(mutations):
                with self.subTest(item=item, case=i):
                    api = healthy()
                    mutate(api)
                    code, text = run_audit(api)
                    self.assertEqual(code, 1, text)
                    v = verdicts(text)
                    self.assertEqual({k for k, x in v.items() if x == "FAIL"}, {item}, text)
        api = healthy()
        api.installations[1].update(repository_selection="all")
        v = verdicts(run_audit(api)[1])
        self.assertEqual({k for k, x in v.items() if x == "FAIL"},
                         {"installation-allinoneime-release", "release-app-installation"})

    def test_unverifiable_and_unreadable(self):
        api = healthy()
        api.parent_rulesets = [rule_set(8, {"name": "Org rules", "enforcement": "active"}, "MicroZ-LLC",
                                        "Organization")]
        code, text = run_audit(api)
        self.assertEqual(code, 0, text)
        self.assertEqual(verdicts(text)["rel-other-rulesets"], "UNVERIFIABLE")
        self.assertIn('"Org rules" (Organization MicroZ-LLC, active)', text.split("check by hand:")[1])
        api.parent_rulesets[0]["enforcement"] = "disabled"
        self.assertEqual(verdicts(run_audit(api)[1])["rel-other-rulesets"], "PASS")
        for status in (403, 404):
            with self.subTest(status):
                api = healthy()
                api.fail[("GET", "orgs/MicroZ-LLC/installations")] = status
                code, text = run_audit(api)
                self.assertEqual(code, 0, text)
                v = verdicts(text)
                self.assertEqual(v["app-installations"], "UNVERIFIABLE")
                self.assertEqual(v["release-app-installation"], "UNVERIFIABLE")
                api = healthy()
                api.fail[("GET", "user/installations/11/repositories")] = status
                v = verdicts(run_audit(api)[1])
                self.assertEqual(v["installation-claude"], "UNVERIFIABLE")
                self.assertEqual(v["release-app-installation"], "PASS")
                api = healthy()  # the release App's own repository list: unknown scope, not a FAIL
                api.fail[("GET", "user/installations/12/repositories")] = status
                code, text = run_audit(api)
                v = verdicts(text)
                self.assertEqual(v["installation-allinoneime-release"], "UNVERIFIABLE")
                self.assertEqual(v["release-app-installation"], "UNVERIFIABLE")
                self.assertEqual([k for k, x in v.items() if x == "FAIL"], [])
                self.assertEqual(code, 0, text)
                self.assertIn("check by hand that it sees only MicroZ-LLC/AllInOneIME", text)
                # Review v2 finding 7: a known permission mismatch still fails; the scope stays a manual check.
                api.installations[1]["permissions"].update(workflows="read")
                code, text = run_audit(api)
                self.assertEqual(verdicts(text)["release-app-installation"], "FAIL", text)
                self.assertEqual(code, 1, text)
                self.assertIn("permissions are", text)
                self.assertIn("check by hand that it sees only MicroZ-LLC/AllInOneIME", text)
        api = healthy()
        api.fail[("GET", "orgs/MicroZ-LLC/installations")] = 500
        self.assertEqual(verdicts(run_audit(api)[1])["app-installations"], "FAIL")
        api = healthy()
        api.fail[("GET", "repos/%s/environments/1-sign-rc/secrets" % REL)] = 404
        code, text = run_audit(api)
        self.assertEqual(code, 1)
        self.assertIn("FAIL 1-sign-rc-secrets cannot read", text)
        api = healthy()
        api.objects["orgs/MicroZ-LLC/memberships/" + ASSISTANT] = ["not", "an", "object"]
        self.assertEqual(verdicts(run_audit(api)[1])["org-membership-assistant"], "FAIL")
        api = healthy()
        api.environments["1-sign-rc"]["reviewers"] = [{"type": "User", "id": OWNER_ID}]
        orig = api.environment

        def odd_rule(method, path, env, policies, pid, body):
            status, data = orig(method, path, env, policies, pid, body)
            if data and "protection_rules" in data:
                data["protection_rules"].append({"id": 9, "type": "custom_gate"})
            return status, data
        api.environment = odd_rule
        self.assertEqual({k for k, x in verdicts(run_audit(api)[1]).items() if x == "FAIL"},
                         {"1-sign-rc-rule-types", "2-ship-to-all-users-rule-types"})

    def test_main(self):
        api = healthy()
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(audit.main([*ARGS, "--owner-id", str(OWNER_ID)], api=api), 0)
            api.objects["repos/" + REL]["visibility"] = "private"
            self.assertEqual(audit.main([*ARGS, "--owner-id", str(OWNER_ID)], api=api), 1)
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            for args in ([*ARGS], [*ARGS, "--owner-id", "0"], [*ARGS, "--owner-id", "x"],
                         ["--owner", "a" * 40, *ARGS[2:], "--owner-id", "1"]):
                with self.subTest(args):
                    self.assertEqual(audit.main(args, api=api), 2)
        calls = len(api.calls)
        with contextlib.redirect_stdout(out):
            self.assertEqual(audit.main([*ARGS, "--dry-run"], api=api), 0)
        self.assertEqual(len(api.calls), calls, "a dry run reads nothing")


if __name__ == "__main__":
    unittest.main()
