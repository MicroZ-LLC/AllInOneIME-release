"""A scratch area to run the shell scripts against tests/fakebin: a copy of the release repository with a
test pins.json, a workspace, RUNNER_TEMP, a fake log, and a test certificate made by openssl."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile

from tests import ROOT, builders

FAKEBIN = os.path.join(ROOT, "tests", "fakebin")
P12_PASSWORD = "FAKE-NOT-A-KEY-p12-password"
P12_B64 = base64.b64encode(b"FAKE-NOT-A-KEY p12 bytes").decode()
P8_B64 = base64.b64encode(b"FAKE-NOT-A-KEY p8 bytes").decode()

# Appended to the test copy of scripts/relcore/http.py: the scripts' Python never reaches the network in
# tests. A URL is served from $FAKE_STATE/fetch/<sha256 of the URL> (after the same host check), else 404.
OFFLINE_FETCHER = """

class Fetcher:  # replaced by tests/scriptenv.py
    def get(self, url, max_bytes, hosts):
        import os as _os
        if not host_ok(url, hosts):
            raise Refusal("refusing to fetch a URL outside the allowed hosts")
        path = _os.path.join(_os.environ["FAKE_STATE"], "fetch", hashlib.sha256(url.encode()).hexdigest())
        if not _os.path.exists(path):
            raise HttpError(404, url)
        with open(path, "rb") as f:
            data = f.read()
        if len(data) > max_bytes:
            raise Refusal("too large")
        return data

    def digest(self, url, max_bytes, budget=DOWNLOAD_SECONDS):
        data = self.get(url, max_bytes, ASSET_HOSTS)
        return hashlib.sha256(data).hexdigest(), len(data)
"""


def make_cert(path: str, days: int = 30, subject: str = "/CN=Developer ID Application: MicroZ LLC (9SR8N3UD5Y)"
              "/OU=9SR8N3UD5Y/O=MicroZ LLC/C=US") -> str:
    d = os.path.dirname(path)
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", str(days), "-subj", subject,
                    "-keyout", os.path.join(d, "test-key.pem"), "-out", path], check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    os.unlink(os.path.join(d, "test-key.pem"))
    out = subprocess.run(["openssl", "x509", "-in", path, "-noout", "-fingerprint", "-sha1"], check=True,
                         stdout=subprocess.PIPE).stdout.decode()
    return out.strip().split("=", 1)[1].replace(":", "").upper()


def git_repo(path: str) -> str:
    """A one-commit git repository at `path` that serves any commit by SHA; returns the commit."""
    env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid", GIT_COMMITTER_NAME="t",
               GIT_COMMITTER_EMAIL="t@example.invalid")

    def git(*args):
        subprocess.run(["git"] + list(args), cwd=path, check=True, env=env, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL)
    os.makedirs(path)
    git("init", "-q", "-b", "main")
    with open(os.path.join(path, "README"), "w") as f:
        f.write(path)
    git("add", ".")
    git("commit", "-q", "-m", "x")
    git("config", "uploadpack.allowAnySHA1InWant", "true")
    return subprocess.run(["git", "rev-parse", "HEAD"], cwd=path, stdout=subprocess.PIPE,
                          universal_newlines=True, check=True).stdout.strip()


class ScriptEnv:
    def __init__(self, cert_days: int = 30, pins_over=None):
        self.tmp = tempfile.mkdtemp(prefix="relscripts-")
        self.self_dir = os.path.join(self.tmp, "self")
        shutil.copytree(os.path.join(ROOT, "scripts"), os.path.join(self.self_dir, "scripts"),
                        ignore=shutil.ignore_patterns("__pycache__"))
        shutil.copytree(os.path.join(ROOT, "entitlements"), os.path.join(self.self_dir, "entitlements"))
        with open(os.path.join(self.self_dir, "scripts", "relcore", "http.py"), "a", encoding="utf-8") as f:
            f.write(OFFLINE_FETCHER)
        self.ws = os.path.join(self.tmp, "ws")
        self.runner_temp = os.path.join(self.tmp, "runner-temp")
        for d in (self.ws, self.runner_temp):
            os.makedirs(d)
        self.log = os.path.join(self.tmp, "fake.log")
        self.output = os.path.join(self.tmp, "github-output")
        # First on PATH: `python3` is the interpreter running the tests. On macOS the host's python3 can be the
        # /usr/bin xcrun shim, which fails once build.sh exports the test's empty DEVELOPER_DIR (review v2 finding 11).
        self.pybin = os.path.join(self.tmp, "python-bin")
        os.makedirs(self.pybin)
        os.symlink(os.path.realpath(sys.executable), os.path.join(self.pybin, "python3"))
        os.makedirs(os.path.join(self.tmp, "cert"))
        self.cert = os.path.join(self.tmp, "cert", "cert.pem")
        self.sha1 = make_cert(self.cert, cert_days)
        self.pins = builders.parts_pins()
        self.pins["developer_id_cert_sha1"] = self.sha1
        for meta in [k for k in self.pins if k.startswith("_")]:
            self.pins.pop(meta)
        if pins_over:
            pins_over(self.pins)
        self.write_pins()
        self.env = {
            "PATH": os.pathsep.join([self.pybin, FAKEBIN, os.environ.get("PATH", "/usr/bin:/bin")]),
            "HOME": self.tmp, "LANG": "C.UTF-8", "TMPDIR": os.path.join(self.tmp, "tmpdir"),
            "FAKE_LOG": self.log, "FAKE_STATE": os.path.join(self.tmp, "state"), "FAKE_CERT_PEM": self.cert,
            "FAKE_SHA1": self.sha1,
            "RUNNER_TEMP": self.runner_temp, "GITHUB_OUTPUT": self.output,
            "VERSION": "0.7.9", "BUILD": "37", "R": "a1" * 20, "C": "c0" * 20,
            "GITHUB_RUN_ID": "4242", "GITHUB_RUN_ATTEMPT": "1",
        }
        os.makedirs(self.env["TMPDIR"])

    def serve(self, url: str, data: bytes) -> None:
        """Make the offline fetcher return `data` for `url`."""
        d = os.path.join(self.env["FAKE_STATE"], "fetch")
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, hashlib.sha256(url.encode()).hexdigest()), "wb") as f:
            f.write(data)

    def write_pins(self) -> None:
        with open(os.path.join(self.self_dir, "pins.json"), "w", encoding="utf-8") as f:
            json.dump(self.pins, f, ensure_ascii=False, indent=2)

    def real_env(self) -> dict:
        return {"DEVID_P12_BASE64": P12_B64, "DEVID_P12_PASSWORD": P12_PASSWORD, "NOTARY_KEY_P8_BASE64": P8_B64}

    def script(self, name: str) -> str:
        return os.path.join(self.self_dir, "scripts", name)

    def run(self, argv: list, env: dict | None = None, cwd: str | None = None) -> subprocess.CompletedProcess:
        e = dict(self.env)
        e.update(env or {})
        if argv and not os.path.isabs(argv[0]) and argv[0].endswith(".sh"):
            argv = [self.script(argv[0])] + argv[1:]
        return subprocess.run(argv, cwd=cwd or self.ws, env=e, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              universal_newlines=True)

    def calls(self, name: str | None = None) -> list:
        if not os.path.exists(self.log):
            return []
        with open(self.log, encoding="utf-8") as f:
            items = [json.loads(line) for line in f if line.strip()]
        return [c for c in items if name is None or c[0] == name]

    def log_text(self) -> str:
        if not os.path.exists(self.log):
            return ""
        with open(self.log, encoding="utf-8") as f:
            return f.read()

    def outputs(self) -> dict:
        out = {}
        if os.path.exists(self.output):
            with open(self.output, encoding="utf-8") as f:
                for line in f:
                    k, _, v = line.rstrip("\n").partition("=")
                    out[k] = v
        return out

    def make_parts(self, where: str = "work/parts") -> str:
        root = os.path.join(self.ws, where)
        builders.make_parts_tree(root, self.pins)
        return root

    def cleanup(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)
