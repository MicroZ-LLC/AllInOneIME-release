"""Delta section 4: the interface rules on the Python side (output writer, escaping, HTTP, 404, local tools)."""
from __future__ import annotations

import contextlib
import email.message
import io
import os
import re
import subprocess
import sys
import tempfile
import unittest
import urllib.error
import urllib.request
import urllib.response

from tests import ROOT, SCRIPTS
from relcore import ghio, http
from relcore.errors import Refusal
from relcore.github import ApiError, GitHub, UrllibTransport, api_opener, merge_pages

import rel  # scripts/rel.py

API = "https://api.github.com"


class _Raising(io.BytesIO):
    """A body whose read fails with the given exception."""

    def __init__(self, exc):
        super().__init__(b"")
        self.exc = exc

    def read(self, n=-1):
        raise self.exc


class FakeHTTPS(urllib.request.BaseHandler):
    """Answers https requests from a list of (status, headers, body); records what was asked."""
    handler_order = 100  # before urllib's own HTTPSHandler

    def __init__(self, responses: list):
        self.responses = list(responses)
        self.seen: list = []

    def https_open(self, req):
        self.seen.append((req.get_method(), req.full_url, req.get_header("Authorization")))
        if not self.responses:
            raise AssertionError("no response left for %s" % req.full_url)
        status, headers, body = self.responses.pop(0)
        msg = email.message.Message()
        for key, value in (headers or {}).items():
            msg[key] = value
        fp = _Raising(body) if isinstance(body, Exception) else io.BytesIO(body)
        resp = urllib.response.addinfourl(fp, msg, req.full_url, status)
        resp.msg = "fake"
        return resp


JSON = {"Content-Type": "application/json"}


def transport(responses, token="t0ken"):
    fake = FakeHTTPS(responses)
    sleeps: list = []
    os.environ["REL_TEST_TOKEN"] = token
    t = UrllibTransport("REL_TEST_TOKEN", sleep=sleeps.append, opener=api_opener(fake))
    return t, fake, sleeps


class OutputWriter(unittest.TestCase):
    """Rule 4.2."""

    def write(self, values: dict, allowed: tuple) -> str:
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "out")
            os.environ["GITHUB_OUTPUT"] = path
            try:
                ghio.set_outputs(values, allowed)
            finally:
                del os.environ["GITHUB_OUTPUT"]
            with open(path, encoding="ascii") as f:
                return f.read()

    def test_allowed_values(self):
        self.assertEqual(self.write({"a": "x y", "b": 12}, ("a", "b")), "a=x y\nb=12\n")
        self.assertEqual(self.write({"a": "~" * 1024}, ("a",)), "a=%s\n" % ("~" * 1024))

    def test_refusals_exit_10_and_write_nothing(self):
        cases = [({"c": "x"}, "name not allowed"), ({"a": ""}, "empty"), ({"a": "x" * 1025}, "too long"),
                 ({"a": "x\ny"}, "newline"), ({"a": "x\ty"}, "tab"), ({"a": "café"}, "non-ASCII"),
                 ({"a": "\x7f"}, "DEL"), ({"a": True}, "bool"), ({"a": None}, "None"),
                 ({"a": "ok", "b": "bad\n"}, "second value bad")]
        for values, why in cases:
            with self.subTest(why):
                with tempfile.TemporaryDirectory() as tmp:
                    path = os.path.join(tmp, "out")
                    os.environ["GITHUB_OUTPUT"] = path
                    try:
                        with self.assertRaises(Refusal) as cm:
                            ghio.set_outputs(values, ("a", "b"))
                    finally:
                        del os.environ["GITHUB_OUTPUT"]
                    self.assertEqual(cm.exception.code, 10)
                    self.assertFalse(os.path.exists(path))

    def test_set_output_command(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "out")
            env = dict(os.environ, GITHUB_OUTPUT=path)

            def run(*argv):
                return subprocess.run([sys.executable, "-E", "-s", os.path.join(SCRIPTS, "rel.py"), "set-output"]
                                      + list(argv), env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            self.assertEqual(run("parts_sha256", "a" * 64).returncode, 0)
            self.assertEqual(run("client_id", "Iv1.testclient").returncode, 0)
            self.assertEqual(run("signed_at", "1797472551").returncode, 0)
            for argv in (("version", "0.7.9"), ("parts_sha256", "A" * 64), ("parts_size", "0"),
                         ("client_id", "x"), ("signed_at", "17974725510"), ("parts_sha256", "a" * 64 + "\n")):
                with self.subTest(argv):
                    self.assertEqual(run(*argv).returncode, 10)
            with open(path) as f:
                self.assertEqual(f.read(), "parts_sha256=%s\nclient_id=Iv1.testclient\nsigned_at=1797472551\n"
                                 % ("a" * 64))

    def test_shell_scripts_never_write_github_output(self):
        for root in ("scripts", "setup"):
            for name in sorted(os.listdir(os.path.join(ROOT, root))):
                if name.endswith(".sh"):
                    with open(os.path.join(ROOT, root, name), encoding="utf-8") as f:
                        self.assertNotIn("GITHUB_OUTPUT", f.read(), name)

    def test_only_ghio_writes_github_output(self):
        for dirpath, _, files in os.walk(os.path.join(ROOT, "scripts")):
            for name in files:
                if name.endswith(".py") and name != "ghio.py":
                    with open(os.path.join(dirpath, name), encoding="utf-8") as f:
                        self.assertNotIn("GITHUB_OUTPUT\")", f.read().replace("'", '"'), name)


class Escaping(unittest.TestCase):
    """Rule 4.3."""

    def test_md_escape(self):
        self.assertEqual(ghio.md_escape("a*b_c`d[e]f<g>h|i#j!k~l\\m"),
                         "a\\*b\\_c\\`d\\[e\\]f\\<g\\>h\\|i\\#j\\!k\\~l\\\\m")
        self.assertEqual(ghio.md_escape("::error::x\r\x00\x1b[31m  \x85y"), "::error::x\\[31my")
        self.assertEqual(ghio.md_escape("x" * 250), "x" * 200)
        self.assertEqual(ghio.md_escape("*" * 150), "\\*" * 100)
        self.assertEqual(ghio.md_escape("a" * 199 + "*"), "a" * 199)  # an escape is never cut in half
        lines = ghio.md_escape("\n".join(str(i) for i in range(400))).split("\n")
        self.assertEqual(len(lines), 301)
        self.assertEqual(lines[-1], "… truncated")
        self.assertEqual(lines[299], "299")

    def test_api_message_goes_to_the_summary_only(self):
        evil = "::add-mask::x\n::error::<b>evil</b> | [link](https://x)"

        class Bad:
            def request(self, method, path, **kw):
                return 404, {"message": evil}

            def upload(self, *a):
                raise AssertionError

        gh = GitHub(Bad())
        out, err = io.StringIO(), io.StringIO()
        with tempfile.TemporaryDirectory() as tmp:
            summary = os.path.join(tmp, "summary")
            os.environ["GITHUB_STEP_SUMMARY"] = summary
            try:
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    try:
                        gh.commit("MicroZ-LLC/AllInOneIME", "a" * 40)
                    except Refusal as e:
                        code = rel.report(e)
            finally:
                del os.environ["GITHUB_STEP_SUMMARY"]
            with open(summary, encoding="utf-8") as f:
                text = f.read()
        self.assertEqual(code, 10)
        self.assertNotIn("evil", out.getvalue() + err.getvalue())
        self.assertNotIn("add-mask", out.getvalue() + err.getvalue())
        self.assertIn("::error::GitHub API GET /repos/MicroZ-LLC/AllInOneIME/commits/", out.getvalue())
        # The summary file is not parsed for workflow commands; the markdown in it is escaped.
        self.assertIn("\\<b\\>evil\\</b\\> \\| \\[link\\](https://x)", text)

    def test_an_unwritable_summary_keeps_the_exit_code(self):
        """Review v2 finding 2: the summary is a diagnostic; failing to write it never changes the outcome."""
        with tempfile.TemporaryDirectory() as tmp:
            os.environ["GITHUB_STEP_SUMMARY"] = os.path.join(tmp, "no-such-dir", "summary")
            try:
                with contextlib.redirect_stdout(io.StringIO()) as out:
                    code = rel.report(Refusal("post-check failed", 4, detail="untrusted"))
            finally:
                del os.environ["GITHUB_STEP_SUMMARY"]
        self.assertEqual(code, 4)
        self.assertIn("the step summary cannot be written", out.getvalue())


class Http(unittest.TestCase):
    """Rule 4.5: the API transport."""

    def test_fixed_base_and_no_url_paths(self):
        t, fake, _ = transport([(200, JSON, b"{}")])
        self.assertEqual(t.request("GET", "/repos/a/b"), (200, {}))
        self.assertEqual(fake.seen[0][1], API + "/repos/a/b")
        for bad in ("https://evil.example/repos/a/b", "repos/a/b", "//evil.example/x"):
            with self.assertRaises(ApiError):
                t.request("GET", bad)

    def test_pagination_stays_on_the_api(self):
        t, _, _ = transport([(200, dict(JSON, Link='<%s/repos/a/b/pulls?page=2>; rel="next"' % API), b"[1]"),
                             (200, JSON, b"[2]")])
        self.assertEqual(t.request("GET", "/repos/a/b/pulls"), (200, [1, 2]))
        for link in ('<https://evil.example/repos/a/b/pulls?page=2>; rel="next"',
                     '<https://api.github.com.evil.example/x>; rel="next"', '<http://api.github.com/x>; rel="next"'):
            t, _, _ = transport([(200, dict(JSON, Link=link), b"[1]")])
            with self.assertRaises(ApiError) as cm:
                t.request("GET", "/repos/a/b/pulls")
            self.assertEqual(cm.exception.code, 10)

    def test_a_failing_later_page_and_too_many_pages(self):
        nxt = dict(JSON, Link='<%s/x?page=2>; rel="next"' % API)
        t, _, _ = transport([(200, nxt, b"[1]"), (404, JSON, b"{}")])
        with self.assertRaises(ApiError):
            t.request("GET", "/x")
        t, _, _ = transport([(200, nxt, b"[1]")] * 100)
        with self.assertRaises(ApiError):
            t.request("GET", "/x")

    def test_get_retries_only_on_502_503_504_and_secondary_limit(self):
        for status, headers, body in ((502, JSON, b"{}"), (503, JSON, b"{}"), (504, JSON, b"{}"),
                                      (403, dict(JSON, **{"Retry-After": "7"}), b"{}"),
                                      (403, JSON, b'{"message": "You have exceeded a secondary rate limit"}'),
                                      (429, dict(JSON, **{"Retry-After": "1"}), b"{}")):
            with self.subTest(status=status, body=body):
                t, fake, sleeps = transport([(status, headers, body)] * 3 + [(200, JSON, b"[1]")])
                self.assertEqual(t.request("GET", "/x"), (200, [1]))
                self.assertEqual(len(fake.seen), 4)
                self.assertEqual(len(sleeps), 3)
        t, fake, _ = transport([(502, JSON, b"{}")] * 4)
        self.assertEqual(t.request("GET", "/x")[0], 502)
        self.assertEqual(len(fake.seen), 4)  # three retries, then the failure is returned
        for status in (500, 404, 403, 401, 422):
            t, fake, _ = transport([(status, JSON, b'{"message": "no"}')])
            self.assertEqual(t.request("GET", "/x")[0], status)
            self.assertEqual(len(fake.seen), 1)

    def test_writes_are_never_retried(self):
        for method in ("POST", "PATCH", "DELETE"):
            t, fake, sleeps = transport([(502, JSON, b"{}")])
            self.assertEqual(t.request(method, "/x", body={})[0], 502)
            self.assertEqual((len(fake.seen), sleeps), (1, []))
            gh = GitHub(transport([(502, JSON, b"{}")])[0])
            with self.assertRaises(ApiError) as cm:
                if method == "POST":
                    gh.create_release("a/b", tag_name="v1")
                elif method == "PATCH":
                    gh.update_release("a/b", 1, draft=False)
                else:
                    gh.delete_asset("a/b", 1)
            self.assertEqual(cm.exception.code, 10)

    def test_network_error_is_exit_10_without_retry(self):
        class Down(urllib.request.BaseHandler):
            handler_order = 100
            calls = 0

            def https_open(self, req):
                Down.calls += 1
                raise urllib.error.URLError("down")
        t = UrllibTransport("REL_TEST_TOKEN", sleep=lambda s: None, opener=api_opener(Down()))
        with self.assertRaises(ApiError) as cm:
            t.request("GET", "/x")
        self.assertEqual((cm.exception.code, Down.calls), (10, 1))

    def test_an_answer_that_cannot_be_read_is_exit_10(self):
        """Review v2 finding 2: a body that breaks off or cannot be read, of a success or an error answer, is an
        ApiError (exit 10, the caller's recovery runs), never another exception; nothing is retried."""
        import http.client as hc
        for method in ("GET", "PATCH"):
            for status in (200, 404, 502):
                for exc in (hc.IncompleteRead(b"{", 10), ConnectionResetError()):
                    with self.subTest(method=method, status=status, exc=type(exc).__name__):
                        t, fake, sleeps = transport([(status, JSON, exc)])
                        with self.assertRaises(ApiError) as cm:
                            t.request(method, "/x", body={} if method == "PATCH" else None)
                        self.assertEqual((cm.exception.code, len(fake.seen), sleeps), (10, 1, []))

    def test_requests_with_a_token_never_follow_a_redirect(self):
        t, fake, _ = transport([(302, {"Location": API + "/elsewhere"}, b""), (200, JSON, b"{}")])
        with self.assertRaises(ApiError) as cm:
            t.request("GET", "/x")
        self.assertEqual(cm.exception.code, 10)
        self.assertEqual(len(fake.seen), 1)
        self.assertEqual(fake.seen[0][2], "Bearer t0ken")

    def test_invalid_json_is_refused(self):
        for body in (b"{not json", b'{"a": 1, "a": 2}', b'{"a": NaN}'):
            t, _, _ = transport([(200, JSON, body)])
            with self.assertRaises(ApiError):
                t.request("GET", "/x")

    def test_upload_url_is_built_and_checked(self):
        uploads = []

        class T:
            def request(self, *a, **kw):
                raise AssertionError

            def upload(self, url, name, path, ctype):
                uploads.append(url)
                return 201, {"name": name}
        gh = GitHub(T())
        want = "https://uploads.github.com/repos/MicroZ-LLC/AllInOneIME/releases/7/assets"
        gh.upload_asset("MicroZ-LLC/AllInOneIME", {"id": 7, "upload_url": want + "{?name,label}"}, "a", "/dev/null")
        self.assertEqual(uploads, [want])
        for given in ("https://evil.example/repos/MicroZ-LLC/AllInOneIME/releases/7/assets{?name,label}",
                      "https://uploads.github.com/repos/MicroZ-LLC/AllInOneIME/releases/8/assets{?name,label}",
                      "https://uploads.github.com/repos/MicroZ-LLC/AllInOneIME/releases/7/assets2",
                      ""):
            with self.subTest(given):
                with self.assertRaises(ApiError) as cm:
                    gh.upload_asset("MicroZ-LLC/AllInOneIME", {"id": 7, "upload_url": given}, "a", "/dev/null")
                self.assertEqual(cm.exception.code, 10)
        self.assertEqual(len(uploads), 1)
        t, _, _ = transport([])
        for url in ("https://evil.example/x", want + "/../../x", want.replace("https", "http")):
            with self.assertRaises(ApiError):
                t.upload(url, "a", "/dev/null", "application/octet-stream")


class Downloads(unittest.TestCase):
    """Rule 4.5: token-less downloads and their redirects."""

    def fetch(self, url, responses, hosts=http.ASSET_HOSTS):
        fake = FakeHTTPS(responses)
        return http.fetch(url, 1000, hosts, op=http.opener(fake)), fake

    def test_up_to_five_redirects_to_the_download_hosts(self):
        hops = ["https://github.com/a", "https://objects.githubusercontent.com/b",
                "https://release-assets.githubusercontent.com/c", "https://github.com:443/d",
                "https://objects.githubusercontent.com/e"]
        responses = [(302, {"Location": h}, b"") for h in hops] + [(200, {}, b"data")]
        data, fake = self.fetch("https://github.com/start", responses)
        self.assertEqual(data, b"data")
        self.assertEqual([s[1] for s in fake.seen], ["https://github.com/start"] + hops)
        self.assertTrue(all(s[2] is None for s in fake.seen))  # never a token

    def test_six_redirects_refused(self):
        responses = [(302, {"Location": "https://github.com/%d" % i}, b"") for i in range(6)] + [(200, {}, b"x")]
        with self.assertRaises(Refusal):
            self.fetch("https://github.com/start", responses)

    def test_bad_redirect_targets(self):
        for target in ("https://evil.example/x", "http://github.com/x", "https://github.com:8443/x",
                       "https://user:pw@github.com/x", "https://raw.githubusercontent.com/x",
                       "https://github.com.evil.example/x", "ftp://github.com/x"):
            with self.subTest(target):
                with self.assertRaises(Refusal):
                    self.fetch("https://github.com/start", [(302, {"Location": target}, b""), (200, {}, b"x")])

    def test_first_url_must_be_on_the_callers_hosts(self):
        for url, hosts in (("https://evil.example/x", http.ASSET_HOSTS), ("http://github.com/x", http.ASSET_HOSTS),
                           ("https://github.com/x", http.RAW_HOSTS)):
            with self.assertRaises(Refusal):
                self.fetch(url, [(200, {}, b"x")], hosts)
        self.assertEqual(self.fetch("https://raw.githubusercontent.com/x", [(200, {}, b"ok")], http.RAW_HOSTS)[0],
                         b"ok")

    def test_size_limit_and_404(self):
        with self.assertRaises(Refusal):
            self.fetch("https://github.com/x", [(200, {}, b"x" * 1001)])
        with self.assertRaises(http.HttpError) as cm:
            self.fetch("https://github.com/x", [(404, {}, b"")])
        self.assertEqual(cm.exception.status, 404)


    def test_transport_failures_are_network_errors_a_bad_redirect_is_not(self):
        import http.client as hc

        class Broken:
            def __init__(self, exc):
                self.exc = exc

            def open(self, req, timeout=None):
                raise self.exc

        class Body:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def read(self, n):
                raise hc.IncompleteRead(b"x")

        class Opens:
            def open(self, req, timeout=None):
                return Body()
        for op in (Broken(ConnectionResetError()), Broken(hc.RemoteDisconnected()), Opens()):
            with self.subTest(op):
                with self.assertRaises(http.NetworkError) as cm:
                    http.stream_digest("https://github.com/x", 1000, op=op)
                self.assertEqual(cm.exception.code, 10)
        with self.assertRaises(Refusal) as cm:
            self.fetch("https://github.com/start", [(302, {"Location": "https://evil.example/x"}, b"")])
        self.assertNotIsInstance(cm.exception, http.NetworkError)

    def test_a_download_stops_at_its_budget(self):
        """Review finding 15: the caller's budget bounds the connection (socket timeout) and the streamed reads."""
        now = [100.0]
        timeouts = []

        class Slow:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def read(self, n):
                now[0] += 3  # every chunk takes 3 s
                return b"x" * 10

        class Opens:
            def open(self, req, timeout=None):
                timeouts.append(timeout)
                return Slow()
        with self.assertRaises(http.NetworkError):
            http.stream_digest("https://github.com/x", 10 ** 6, op=Opens(), budget=5, clock=lambda: now[0])
        self.assertEqual(now[0], 106.0)  # the second chunk ends after the budget: late, no digest
        self.assertLessEqual(timeouts[0], 5)
        with self.assertRaises(http.NetworkError):  # no time left: nothing is opened
            http.stream_digest("https://github.com/x", 10 ** 6, op=Opens(), budget=0, clock=lambda: now[0])
        self.assertEqual(len(timeouts), 1)

    def test_the_deadline_holds_after_the_last_read(self):
        """Review v2 finding 10: a stream whose end (EOF) comes after the budget is late, not a digest."""
        now = [100.0]

        class LateEnd:
            reads = [(3, b"x" * 10), (5, b"")]  # data at 3 s, then the end at 8 s: over a 5 s budget

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def read(self, n):
                took, data = self.reads.pop(0)
                now[0] += took
                return data

        class Opens:
            def open(self, req, timeout=None):
                return LateEnd()
        with self.assertRaises(http.NetworkError):
            http.stream_digest("https://github.com/x", 10 ** 6, op=Opens(), budget=5, clock=lambda: now[0])

    def test_a_blocked_read_is_cut_at_the_deadline(self):
        """Review v2 finding 10: one absolute deadline also interrupts a read that blocks (an outer timeout), not
        only the next read."""
        import time as _time

        class Stuck:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def read(self, n):
                _time.sleep(5)
                return b""

        class Opens:
            def open(self, req, timeout=None):
                return Stuck()
        start = _time.monotonic()
        with self.assertRaises(http.NetworkError):
            http.stream_digest("https://github.com/x", 10 ** 6, op=Opens(), budget=0.5)
        self.assertLess(_time.monotonic() - start, 3)


class CompleteLists(unittest.TestCase):
    """Rule 4.1: a wrapped list (runs, jobs, check runs, artifacts) must hold total_count items."""

    def gh(self, page):
        class T:
            def request(self, method, path, **kw):
                return 200, page
        return GitHub(T())

    def test_total_count_must_match(self):
        R = "MicroZ-LLC/AllInOneIME"
        runs = [{"id": 1}, {"id": 2}]
        self.assertEqual(self.gh({"total_count": 2, "workflow_runs": runs}).workflow_runs(R), runs)
        for page in ({"total_count": 3, "workflow_runs": runs}, {"workflow_runs": runs},
                     {"total_count": "2", "workflow_runs": runs}, {"total_count": True, "workflow_runs": runs[:1]}):
            with self.subTest(page):
                with self.assertRaises(ApiError) as cm:
                    self.gh(page).workflow_runs(R)
                self.assertEqual(cm.exception.code, 10)
        for call in (lambda g: g.run_jobs(R, 1, 1), lambda g: g.run_jobs_all(R, 1), lambda g: g.run_artifacts(R, 1),
                     lambda g: g.check_runs(R, "a" * 40, "Quality gate")):
            with self.assertRaises(ApiError):
                call(self.gh({"total_count": 5, "jobs": [], "artifacts": [], "check_runs": []}))

    def test_ids_are_typed_and_unique_and_page_totals_stable(self):
        """Review v2 finding 3: a repeated row can stand in for a missing one at the same length, and a later page
        with another total_count belongs to another list."""
        R = "MicroZ-LLC/AllInOneIME"
        for page in ({"total_count": 2, "workflow_runs": [{"id": 1}, {"id": 1}]},
                     {"total_count": 2, "workflow_runs": [{"id": 1}, {"id": "2"}]},
                     {"total_count": 2, "workflow_runs": [{"id": 1}, {"id": True}]},
                     {"total_count": 2, "workflow_runs": [{"id": 1}, {}]},
                     {"total_count": 2, "workflow_runs": [{"id": 1}, 2]}):
            with self.subTest(page):
                with self.assertRaises(ApiError) as cm:
                    self.gh(page).workflow_runs(R)
                self.assertEqual(cm.exception.code, 10)
        pages = [{"total_count": 3, "jobs": [{"id": 1}, {"id": 2}]}, {"total_count": 2, "jobs": [{"id": 3}]}]
        with self.assertRaises(ApiError):
            merge_pages(pages)
        pages[1]["total_count"] = 3
        self.assertEqual(merge_pages(pages), {"total_count": 3, "jobs": [{"id": 1}, {"id": 2}, {"id": 3}]})

    def test_over_the_limit_is_a_refusal(self):
        page = {"total_count": 1001, "workflow_runs": [{"id": i} for i in range(1000)]}
        with self.assertRaises(Refusal) as cm:
            self.gh(page).workflow_runs("MicroZ-LLC/AllInOneIME-release", limit=1000)
        self.assertEqual(cm.exception.code, 1)
        self.assertIn("too many workflow_runs to check", cm.exception.message)


class NotFound(unittest.TestCase):
    """Rule 4.6: 404 means absent only for a tag ref, a branch, a release by tag and a file at a commit."""

    def gh(self, status, body=None):
        class T:
            def request(self, method, path, **kw):
                return status, body if body is not None else {"message": "Not Found"}

            def upload(self, *a):
                raise AssertionError
        return GitHub(T())

    def test_absent(self):
        gh = self.gh(404)
        self.assertIsNone(gh.tag_sha("a/b", "v1.0.0"))
        self.assertIsNone(gh.branch_sha("a/b", "release-1.0.0"))
        self.assertIsNone(gh.release_by_tag("a/b", "v1.0.0"))
        self.assertIsNone(gh.file_at("a/b", "Package.swift", "a" * 40))

    def test_errors(self):
        calls = {
            "commit": lambda g: g.commit("a/b", "a" * 40),
            "latest release": lambda g: g.latest_release("a/b"),
            "directory": lambda g: g.dir_at("a/b", "changes", "a" * 40),
            "workflow runs": lambda g: g.workflow_runs("a/b", workflow="release.yml"),
            "run jobs": lambda g: g.run_jobs("a/b", 1, 1),
            "artifacts": lambda g: g.run_artifacts("a/b", 1),
            "releases": lambda g: g.releases("a/b"),
            "release": lambda g: g.release("a/b", 1),
            "compare": lambda g: g.compare("a/b", "v1", "a" * 40),
            "pulls": lambda g: g.open_pulls("a/b", "main"),
            "issues": lambda g: g.open_issues("a/b", "release-blocker"),
            "check runs": lambda g: g.check_runs("a/b", "a" * 40, "Quality gate"),
        }
        for status in (404, 403):
            for name, call in calls.items():
                with self.subTest(status=status, call=name):
                    with self.assertRaises(ApiError) as cm:
                        call(self.gh(status))
                    self.assertEqual(cm.exception.code, 10)
        for status in (403, 500):
            for call in (lambda g: g.tag_sha("a/b", "v1"), lambda g: g.branch_sha("a/b", "x"),
                         lambda g: g.release_by_tag("a/b", "v1"), lambda g: g.file_at("a/b", "x", "a" * 40)):
                with self.assertRaises(ApiError):
                    call(self.gh(status))

    def test_file_at_needs_a_commit(self):
        with self.assertRaises(ApiError):
            self.gh(200).file_at("a/b", "x", "v0.7.8")

    def test_malformed_answers(self):
        with self.assertRaises(ApiError):
            self.gh(200, {"name": "other", "commit": {"sha": "a" * 40}}).branch_sha("a/b", "release-1")
        with self.assertRaises(ApiError):
            self.gh(200, {"ref": "refs/tags/v1", "object": {"type": "blob", "sha": "a" * 40}}).tag_sha("a/b", "v1")
        with self.assertRaises(ApiError):
            self.gh(200, {"workflow_runs": "x"}).workflow_runs("a/b")


class LocalTools(unittest.TestCase):
    """Rule 4.10 (release.py here; onscreen.py in test_onscreen.py)."""

    def test_release_py_validates_the_version_before_any_command(self):
        for bad in ("0.7", "v0.7.9", "0.7.9;rm", "0.7.9\n", "--x", "01.2.3"):
            with self.subTest(bad):
                proc = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "release.py"), "status", bad],
                                      stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                      env=dict(os.environ, PATH="/nonexistent"))
                self.assertEqual(proc.returncode, 2, proc.stderr)

    def test_no_shell_true_anywhere(self):
        for root in ("scripts", "tools", "setup"):
            for dirpath, _, files in os.walk(os.path.join(ROOT, root)):
                for name in files:
                    if name.endswith(".py"):
                        with open(os.path.join(dirpath, name), encoding="utf-8") as f:
                            text = f.read()
                        self.assertIsNone(re.search(r"shell\s*=\s*True", text), name)
                        self.assertNotIn("os.system(", text, name)
                        self.assertNotIn("os.popen(", text, name)


if __name__ == "__main__":
    unittest.main()
