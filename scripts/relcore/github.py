"""The GitHub API layer: a Transport interface, two transports and typed helpers."""
from __future__ import annotations

import base64
import http.client
import json
import os
import re
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request

try:
    from typing import Protocol
except ImportError:  # pragma: no cover
    Protocol = object  # type: ignore

from . import strictjson
from .errors import Refusal, UNEXPECTED, USAGE

API = "https://api.github.com"
UPLOADS = "https://uploads.github.com"
UPLOAD_URL = re.compile(r"https://uploads\.github\.com/repos/[A-Za-z0-9-]+/[A-Za-z0-9._-]+/releases/[0-9]+/assets")
LIST_KEYS = ("workflow_runs", "jobs", "check_runs", "artifacts")
MAX_PAGES = 100
SHA = re.compile(r"[0-9a-f]{40}")
# A failure to reach the API or to read its answer (also a body that breaks off: http.client.IncompleteRead).
TRANSPORT = (urllib.error.URLError, OSError, http.client.HTTPException)


class ApiError(Refusal):
    """An API failure: exit 10. The API's own message is untrusted: it goes to `detail` (summary only)."""

    def __init__(self, status: int, message: str, method: str = "", path: str = "", api_message: str = ""):
        super().__init__("GitHub API %s %s: %s%s" % (method, path, "HTTP %d " % status if status else "", message),
                         UNEXPECTED, detail=api_message or None)
        self.status = status


class Transport(Protocol):
    def request(self, method: str, path: str, *, params: dict | None = None,
                body: dict | None = None, accept: str | None = None) -> tuple: ...

    def upload(self, upload_url: str, name: str, path: str, content_type: str) -> tuple: ...


def merge_pages(pages: list) -> object:
    """Concatenate paginated results (lists, or the list field of a wrapper object). Every page of a wrapped list
    must carry the first page's total_count: another total is another list (rule 4.1)."""
    if not pages:
        return []
    first = pages[0]
    if isinstance(first, list):
        out = []
        for page in pages:
            if not isinstance(page, list):
                raise ApiError(0, "a page of a list is not a list")
            out.extend(page)
        return out
    if isinstance(first, dict):
        merged = dict(first)
        for key in LIST_KEYS:
            if isinstance(first.get(key), list):
                merged[key] = []
                total = first.get("total_count")
                for page in pages:
                    if not isinstance(page, dict) or not isinstance(page.get(key), list):
                        raise ApiError(0, "a page of %s is malformed" % key)
                    if type(page.get("total_count")) is not type(total) or page.get("total_count") != total:
                        raise ApiError(0, "the pages of %s disagree on total_count" % key)
                    merged[key].extend(page[key])
        return merged
    return first


def _next_link(header: str | None) -> str | None:
    if not header:
        return None
    for part in header.split(","):
        m = re.match(r'\s*<([^>]+)>\s*;\s*rel="next"', part)
        if m:
            return m.group(1)
    return None


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Rule 4.5: a request with a token never follows a redirect."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: N802 (stdlib name)
        raise ApiError(code, "refused to follow a redirect", req.get_method(),
                       urllib.parse.urlsplit(req.full_url).path)


def api_opener(*extra) -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(_NoRedirect(), *extra)


def retryable(status: int, headers, body: bytes) -> bool:
    """502/503/504, or a secondary rate limit (403/429 with retry-after or the documented message)."""
    if status in (502, 503, 504):
        return True
    if status in (403, 429):
        return bool(headers and headers.get("retry-after")) or b"secondary rate limit" in (body or b"").lower()
    return False


class UrllibTransport:
    """api.github.com (fixed base) with the token from an environment variable (never logged)."""

    RETRIES = 3

    def __init__(self, token_env: str = "GH_TOKEN", sleep=time.sleep, opener=None):
        self.token_env = token_env
        self.sleep = sleep
        self.opener = opener or api_opener()

    def _headers(self, accept: str | None, content_type: str | None = None) -> dict:
        h = {"Accept": accept or "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28",
             "User-Agent": "allinoneime-release"}
        token = os.environ.get(self.token_env, "")
        if token:
            h["Authorization"] = "Bearer " + token
        if content_type:
            h["Content-Type"] = content_type
        return h

    def _once(self, method: str, url: str, data: bytes | None, headers: dict) -> tuple:
        """Rule 4.5: only a GET is retried (3 times, backoff), and only on 502/503/504 or a secondary rate limit.
        A network error, also while reading an answer's body (success or error), is exit 10 at once."""
        path = urllib.parse.urlsplit(url).path
        for attempt in range(self.RETRIES + 1):
            req = urllib.request.Request(url, data=data, method=method, headers=headers)
            try:
                with self.opener.open(req, timeout=30) as resp:
                    return resp.status, resp.read(), resp.headers
            except urllib.error.HTTPError as e:
                try:
                    body = e.read()
                except TRANSPORT as x:
                    raise ApiError(e.code, "network error reading the answer (%s)" % type(x).__name__, method, path)
                if method == "GET" and attempt < self.RETRIES and retryable(e.code, e.headers, body):
                    wait = (e.headers.get("retry-after") or "") if e.headers else ""
                    self.sleep(min(int(wait), 120) if re.fullmatch(r"[0-9]{1,6}", wait) else 2 ** (attempt + 1))
                    continue
                return e.code, body, e.headers
            except TRANSPORT as e:
                raise ApiError(0, "network error (%s)" % type(e).__name__, method, path)
        raise ApiError(0, "retries exhausted", method, path)  # pragma: no cover (the loop returns)

    @staticmethod
    def _decode(raw: bytes, headers, method: str, path: str) -> object:
        ctype = (headers.get("Content-Type") or "") if headers else ""
        if not raw:
            return None
        if "json" in ctype:
            try:
                return strictjson.loads(raw)
            except ValueError:
                raise ApiError(0, "the response is not valid JSON", method, path)
        return raw

    def request(self, method, path, *, params=None, body=None, accept=None):
        if not path.startswith("/") or path.startswith("//") or "://" in path:
            raise ApiError(0, "not an API path", method, "")
        url = API + path
        if params:
            url += ("&" if "?" in url else "?") + urllib.parse.urlencode(params)
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = self._headers(accept, "application/json" if data is not None else None)
        status, raw, hdrs = self._once(method, url, data, headers)
        result = self._decode(raw, hdrs, method, path)
        if method != "GET" or status != 200:
            return status, result
        pages = [result]
        nxt = _next_link(hdrs.get("Link") if hdrs else None)
        while nxt:
            if not nxt.startswith(API + "/"):
                raise ApiError(0, "pagination left the API host", method, path)
            if len(pages) >= MAX_PAGES:
                raise ApiError(0, "more than %d pages" % MAX_PAGES, method, path)
            status, raw, hdrs = self._once("GET", nxt, None, headers)
            if status != 200:
                raise ApiError(status, "a later page failed", method, path)
            pages.append(self._decode(raw, hdrs, method, path))
            nxt = _next_link(hdrs.get("Link") if hdrs else None)
        return 200, merge_pages(pages)

    def upload(self, upload_url, name, path, content_type):
        if not UPLOAD_URL.fullmatch(upload_url):
            raise ApiError(0, "the upload URL is not a release assets URL on uploads.github.com", "POST", "upload")
        url = upload_url + "?" + urllib.parse.urlencode({"name": name})
        with open(path, "rb") as f:
            data = f.read()
        headers = self._headers(None, content_type)
        status, raw, hdrs = self._once("POST", url, data, headers)
        return status, self._decode(raw, hdrs, "POST", "upload")


class GhCliTransport:
    """`gh api` for the local tools on a Mac (uses gh's own login; never `gh auth token`)."""

    def __init__(self, gh: str = "gh"):
        self.gh = gh

    def _run(self, args: list, stdin: bytes | None) -> tuple:
        proc = subprocess.run([self.gh, "api"] + args, input=stdin, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE)
        if proc.returncode == 0:
            out = proc.stdout
            if not out.strip():
                return 200, None
            try:
                return 200, strictjson.loads(out)
            except ValueError:
                return 200, out
        m = re.search(r"\(HTTP (\d{3})\)", proc.stderr.decode("utf-8", "replace"))
        status = int(m.group(1)) if m else 0
        message = proc.stderr.decode("utf-8", "replace").strip().splitlines()[:1]
        return status, {"message": message[0] if message else "gh api failed"}

    def request(self, method, path, *, params=None, body=None, accept=None):
        target = path.lstrip("/")
        if params:
            target += ("&" if "?" in target else "?") + urllib.parse.urlencode(params)
        args = ["--method", method, "-H", "X-GitHub-Api-Version: 2022-11-28"]
        if accept:
            args += ["-H", "Accept: " + accept]
        if method == "GET":
            args += ["--paginate", "--slurp"]
        stdin = None
        if body is not None:
            args += ["--input", "-"]
            stdin = json.dumps(body).encode("utf-8")
        status, result = self._run(args + [target], stdin)
        if method == "GET" and status == 200 and isinstance(result, list):
            result = merge_pages(result)
        return status, result


def _q(text: str) -> str:
    return urllib.parse.quote(text, safe="")


def _qp(text: str) -> str:
    return urllib.parse.quote(text, safe="/")


class GitHub:
    """Typed helpers. Each returns plain dicts and raises ApiError (exit 10).

    Rule 4.6: a 404 means "absent" only for a tag ref, a branch, a release by tag and a file at a commit; any
    other 404 or 403 is an error. A failed POST/PATCH/DELETE/upload is exit 10 at once (a re-run reconciles)."""

    def __init__(self, transport: Transport):
        self.t = transport

    def _call(self, method, path, ok=(200,), absent_on_404=False, **kw):
        status, data = self.t.request(method, path, **kw)
        if absent_on_404 and status == 404:
            return None
        if status not in ok:
            msg = data.get("message", "") if isinstance(data, dict) else ""
            raise ApiError(status, "failed", method, path, api_message=str(msg))
        return data

    def commit(self, repo, sha) -> dict:
        return self._call("GET", "/repos/%s/commits/%s" % (repo, _q(_sha(sha))))

    def branch_sha(self, repo, branch) -> str | None:
        data = self._call("GET", "/repos/%s/branches/%s" % (repo, _qp(branch)), absent_on_404=True)
        if data is None:
            return None
        sha = (data.get("commit") or {}).get("sha") if isinstance(data, dict) else None
        if data.get("name") != branch or not isinstance(sha, str) or not SHA.fullmatch(sha):
            raise ApiError(0, "malformed branch response", "GET", "branches/" + branch)
        return sha

    def tag_sha(self, repo, tag) -> str | None:
        """The commit a tag points to (annotated tags peeled), or None if there is no such tag."""
        data = self._call("GET", "/repos/%s/git/ref/tags/%s" % (repo, _qp(tag)), absent_on_404=True)
        if data is None:
            return None
        if not isinstance(data, dict) or data.get("ref") != "refs/tags/" + tag:
            raise ApiError(0, "malformed tag ref response", "GET", "tags/" + tag)
        obj = data.get("object") or {}
        for _ in range(5):
            if obj.get("type") == "commit" and SHA.fullmatch(str(obj.get("sha"))):
                return obj["sha"]
            if obj.get("type") != "tag" or not SHA.fullmatch(str(obj.get("sha"))):
                raise ApiError(0, "tag %s points to something else than a commit" % tag, "GET", "tags/" + tag)
            obj = (self._call("GET", "/repos/%s/git/tags/%s" % (repo, obj["sha"])) or {}).get("object") or {}
        raise ApiError(0, "tag chain too long", "GET", "tags/" + tag)

    def file_at(self, repo, path, commit) -> bytes | None:
        """A file at a commit (40 hex): its bytes, or None if it does not exist there."""
        data = self._call("GET", "/repos/%s/contents/%s" % (repo, _qp(path)), params={"ref": _sha(commit)},
                          absent_on_404=True)
        if data is None:
            return None
        if not isinstance(data, dict) or data.get("type") != "file":
            raise ApiError(0, "%s is not a file" % path, "GET", path)
        if data.get("encoding") == "base64":
            try:
                return base64.b64decode(data.get("content") or "")
            except ValueError:
                raise ApiError(0, "%s: content is not base64" % path, "GET", path)
        raw = self._call("GET", "/repos/%s/contents/%s" % (repo, _qp(path)), params={"ref": commit},
                         accept="application/vnd.github.raw")
        if not isinstance(raw, bytes):
            raise ApiError(0, "%s: the raw content is not bytes" % path, "GET", path)
        return raw

    def dir_at(self, repo, path, commit) -> list:
        """A directory listing at a commit: [(name, type)]; a missing directory is an error."""
        data = self._call("GET", "/repos/%s/contents/%s" % (repo, _qp(path)), params={"ref": _sha(commit)})
        if not isinstance(data, list) or not all(isinstance(x, dict) for x in data):
            raise ApiError(0, "%s is not a directory" % path, "GET", path)
        return [(x.get("name"), x.get("type")) for x in data]

    def check_runs(self, repo, sha, name) -> list:
        data = self._call("GET", "/repos/%s/commits/%s/check-runs" % (repo, _q(_sha(sha))),
                          params={"check_name": name, "filter": "all", "per_page": 100})
        return _list(data, "check_runs")

    def workflow_runs(self, repo, *, head_sha=None, event=None, branch=None, workflow=None, created=None,
                      limit=None) -> list:
        params = {"per_page": 100}
        for key, value in (("head_sha", head_sha), ("event", event), ("branch", branch), ("created", created)):
            if value is not None:
                params[key] = value
        path = "/repos/%s/actions/workflows/%s/runs" % (repo, _q(workflow)) if workflow else "/repos/%s/actions/runs" % repo
        return _list(self._call("GET", path, params=params), "workflow_runs", limit)

    def workflow_run(self, repo, run_id) -> dict:
        return _dict(self._call("GET", "/repos/%s/actions/runs/%d" % (repo, int(run_id))))

    def run_jobs_all(self, repo, run_id) -> list:
        """The jobs of every attempt of a run (each with its run_attempt)."""
        data = self._call("GET", "/repos/%s/actions/runs/%d/jobs" % (repo, int(run_id)),
                          params={"filter": "all", "per_page": 100})
        return _list(data, "jobs")

    def run_jobs(self, repo, run_id, attempt) -> list:
        data = self._call("GET", "/repos/%s/actions/runs/%d/attempts/%d/jobs" % (repo, int(run_id), int(attempt)),
                          params={"per_page": 100})
        return _list(data, "jobs")

    def run_artifacts(self, repo, run_id) -> list:
        data = self._call("GET", "/repos/%s/actions/runs/%d/artifacts" % (repo, int(run_id)), params={"per_page": 100})
        return _list(data, "artifacts")

    def pending_deployments(self, repo, run_id) -> list:
        return _list(self._call("GET", "/repos/%s/actions/runs/%d/pending_deployments" % (repo, int(run_id))))

    def open_pulls(self, repo, base) -> list:
        return _list(self._call("GET", "/repos/%s/pulls" % repo, params={"state": "open", "base": base,
                                                                        "per_page": 100}))

    def open_issues(self, repo, label) -> list:
        return _list(self._call("GET", "/repos/%s/issues" % repo, params={"state": "open", "labels": label,
                                                                         "per_page": 100}))

    def releases(self, repo) -> list:
        return _list(self._call("GET", "/repos/%s/releases" % repo, params={"per_page": 100}))

    def release(self, repo, release_id) -> dict:
        return _dict(self._call("GET", "/repos/%s/releases/%d" % (repo, int(release_id))))

    def release_assets(self, repo, release_id) -> list:
        return _list(self._call("GET", "/repos/%s/releases/%d/assets" % (repo, int(release_id)),
                                params={"per_page": 100}))

    def release_by_tag(self, repo, tag) -> dict | None:
        data = self._call("GET", "/repos/%s/releases/tags/%s" % (repo, _q(tag)), absent_on_404=True)
        return None if data is None else _dict(data)

    def latest_release(self, repo) -> dict:
        return _dict(self._call("GET", "/repos/%s/releases/latest" % repo))

    def create_release(self, repo, **fields) -> dict:
        return _dict(self._call("POST", "/repos/%s/releases" % repo, ok=(201,), body=fields))

    def update_release(self, repo, release_id, **fields) -> dict:
        return _dict(self._call("PATCH", "/repos/%s/releases/%d" % (repo, int(release_id)), body=fields))

    def delete_asset(self, repo, asset_id) -> None:
        self._call("DELETE", "/repos/%s/releases/assets/%d" % (repo, int(asset_id)), ok=(204,))

    def upload_asset(self, repo: str, release: dict, name: str, path: str) -> dict:
        """Rule 4.5: the URL is built from the repository and the release ID; the release's own upload_url
        must start with it."""
        want = "%s/repos/%s/releases/%d/assets" % (UPLOADS, repo, int(release["id"]))
        given = str(release.get("upload_url", ""))
        if given != want and not given.startswith(want + "{"):
            raise ApiError(0, "the release's upload_url is not %s" % want, "POST", "upload")
        status, data = self.t.upload(want, name, path, "application/octet-stream")
        if status != 201:
            msg = data.get("message", "") if isinstance(data, dict) else ""
            raise ApiError(status, "upload of %s failed" % name, "POST", "upload", api_message=str(msg))
        return _dict(data)

    def compare(self, repo, base, head) -> dict:
        return _dict(self._call("GET", "/repos/%s/compare/%s...%s" % (repo, _q(base), _q(head))))

    def commit_pulls(self, repo, sha) -> list:
        return _list(self._call("GET", "/repos/%s/commits/%s/pulls" % (repo, _q(_sha(sha)))))


def _sha(value: str) -> str:
    if not isinstance(value, str) or not SHA.fullmatch(value):
        raise ApiError(0, "not a 40-hex commit")
    return value


def _list(data: object, key: str | None = None, limit: int | None = None) -> list:
    """A plain list, or the `key` list of a wrapper object, whose `total_count` must equal what was listed and
    whose entries are objects with distinct numeric IDs (rule 4.1: no truncated list; a repeated row must not
    stand in for a missing one). Over `limit` (when given) is a refusal: too many to check."""
    total = None
    if key is not None:
        total = data.get("total_count") if isinstance(data, dict) else None
        data = data.get(key) if isinstance(data, dict) else None
    if not isinstance(data, list):
        raise ApiError(0, "expected a list%s" % (" of " + key if key else ""))
    if key is not None:
        if not isinstance(total, int) or isinstance(total, bool):
            raise ApiError(0, "the list of %s has no total_count" % key)
        if limit is not None and total > limit:
            raise Refusal("too many %s to check (%d, at most %d)" % (key, total, limit))
        if total != len(data):
            raise ApiError(0, "the list of %s is incomplete (%d listed of %d)" % (key, len(data), total))
        ids = [x.get("id") if isinstance(x, dict) else None for x in data]
        if not all(isinstance(i, int) and not isinstance(i, bool) for i in ids) or len(set(ids)) != len(ids):
            raise ApiError(0, "the list of %s has an entry without a numeric ID, or an ID twice" % key)
    return data


def _dict(data: object) -> dict:
    if not isinstance(data, dict):
        raise ApiError(0, "expected an object")
    return data


def from_env(token_env: str = "GH_TOKEN") -> GitHub:
    if not os.environ.get(token_env):
        raise Refusal("%s is empty" % token_env, USAGE)
    return GitHub(UrllibTransport(token_env))
