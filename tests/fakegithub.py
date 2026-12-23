"""FakeTransport: an in-memory model of the GitHub REST API parts the pipeline uses.

Repositories hold branches, tags (light and annotated), files per commit, check runs,
workflow runs (every attempt, with jobs and steps), PRs, issues, and releases with assets
(`digest`, `state`) and an `author` (the caller, `actor`). Hooks (`after_upload`,
`before_publish`, `after_publish`) let tests inject races; `fail` answers a request with an error without applying
it, `lose` applies it once and then answers 502 (a lost response); `log` records every request.
"""
from __future__ import annotations

import base64
import email.message
import hashlib
import http.client
import io
import json
import re
import urllib.parse
import urllib.request
import urllib.response

from relcore.github import UrllibTransport, api_opener
from relcore.http import HttpError


class FakeRepo:
    def __init__(self, full_name: str):
        self.full_name = full_name
        self.branches: dict = {}
        self.tags: dict = {}  # tag -> commit sha (lightweight)
        self.annotated: dict = {}  # tag -> tag object sha
        self.tag_objects: dict = {}  # tag object sha -> commit sha
        self.commits: set = set()
        self.files: dict = {}  # commit sha -> {path: bytes}
        self.check_runs: list = []
        self.runs: list = []  # one dict per attempt
        self.pulls: list = []
        self.issues: list = []
        self.releases: list = []
        self.compares: dict = {}
        self.commit_pulls: dict = {}
        self.artifacts: dict = {}  # run id -> [artifact]
        self.immutable_releases = True
        self.latest_id = None

    def resolve(self, ref: str) -> str | None:
        if ref in self.branches:
            return self.branches[ref]
        if ref in self.tags:
            return self.tags[ref]
        if ref in self.annotated:
            return self.tag_objects[self.annotated[ref]]
        return ref if ref in self.commits else None

    def add_commit(self, sha: str, files: dict | None = None) -> None:
        self.commits.add(sha)
        self.files[sha] = dict(files or {})


def _id_gen():
    n = 5000
    while True:
        n += 1
        yield n


class FakeGitHub:
    def __init__(self):
        self.repos: dict = {}
        self.log: list = []
        self.hooks: dict = {"after_upload": None, "before_publish": None, "after_publish": None}
        self.ids = _id_gen()
        self.fail: dict = {}  # (method, path regex) -> status, to inject API errors
        self.lose: dict = {}  # (method, path regex) -> True: apply once, then answer 502
        self.actor = {"login": "allinoneime-release[bot]", "type": "Bot"}  # the author of what this caller creates

    def repo(self, name: str) -> FakeRepo:
        if name not in self.repos:
            self.repos[name] = FakeRepo(name)
        return self.repos[name]

    # ------------------------------------------------------------------ views
    def release_view(self, repo: FakeRepo, rel: dict) -> dict:
        out = {k: v for k, v in rel.items() if k != "assets"}
        out["assets"] = []
        for a in rel["assets"]:
            view = {k: v for k, v in a.items() if k != "content"}
            view["browser_download_url"] = "https://github.com/%s/releases/download/%s/%s" % (
                repo.full_name, rel["tag_name"], urllib.parse.quote(a["name"]))
            out["assets"].append(view)
        return out

    @staticmethod
    def job_view(run: dict, i: int, job: dict) -> dict:
        """A job as listed: its attempt, and an ID (unique per run attempt) unless the test gave one."""
        return dict(job, run_attempt=run["run_attempt"],
                    id=job.get("id", run["id"] * 1000 + run["run_attempt"] * 100 + i))

    def find_release(self, repo: FakeRepo, release_id: int) -> dict | None:
        for rel in repo.releases:
            if rel["id"] == release_id:
                return rel
        return None

    def requests(self, method: str | None = None, contains: str = "") -> list:
        return [e for e in self.log if (method is None or e[0] == method) and contains in e[1]]

    # -------------------------------------------------------------- transport
    def request(self, method, path, *, params=None, body=None, accept=None):
        self.log.append((method, path, dict(params or {}), body))
        for (m, pat), status in self.fail.items():
            if m == method and re.search(pat, path):
                return status, {"message": "injected failure"}
        m = re.fullmatch(r"/repos/([^/]+/[^/]+)(/.*)?", path)
        if not m:
            return 404, {"message": "Not Found"}
        repo = self.repos.get(m.group(1))
        if repo is None:
            return 404, {"message": "Not Found"}
        rest = urllib.parse.unquote(m.group(2) or "")
        params = params or {}
        result = self._route(repo, method, rest, params, body)
        return self._lost(method, path) or result

    def _lost(self, method: str, path: str):
        for key in list(self.lose):
            if key[0] == method and re.search(key[1], path):
                del self.lose[key]
                return 502, {"message": "Bad Gateway"}
        return None

    def _route(self, repo: FakeRepo, method: str, rest: str, params: dict, body):
        g = re.fullmatch
        if method == "GET" and g(r"/commits/([^/]+)", rest):
            sha = rest.split("/")[2]
            if not re.fullmatch(r"[0-9a-f]{40}", sha):
                return 422, {"message": "No commit found"}
            return (200, {"sha": sha}) if sha in repo.commits else (404, {"message": "Not Found"})
        mm = g(r"/branches/(.+)", rest)
        if method == "GET" and mm:
            sha = repo.branches.get(mm.group(1))
            if sha is None:
                return 404, {"message": "Branch not found"}
            return 200, {"name": mm.group(1), "commit": {"sha": sha}}
        mm = g(r"/git/ref/tags/(.+)", rest)
        if method == "GET" and mm:
            tag = mm.group(1)
            if tag in repo.tags:
                return 200, {"ref": "refs/tags/" + tag, "object": {"sha": repo.tags[tag], "type": "commit"}}
            if tag in repo.annotated:
                return 200, {"ref": "refs/tags/" + tag, "object": {"sha": repo.annotated[tag], "type": "tag"}}
            return 404, {"message": "Not Found"}
        mm = g(r"/git/tags/([0-9a-f]{40})", rest)
        if method == "GET" and mm:
            target = repo.tag_objects.get(mm.group(1))
            if target is None:
                return 404, {"message": "Not Found"}
            return 200, {"sha": mm.group(1), "object": {"sha": target, "type": "commit"}}
        mm = g(r"/contents/(.+)", rest)
        if method == "GET" and mm:
            sha = repo.resolve(params.get("ref", ""))
            files = repo.files.get(sha, {}) if sha else {}
            path = mm.group(1)
            if path in files:
                data = files[path]
                return 200, {"type": "file", "name": path.rsplit("/", 1)[-1], "path": path, "size": len(data),
                             "encoding": "base64", "content": base64.b64encode(data).decode("ascii")}
            children = sorted({p[len(path) + 1:].split("/")[0] for p in files if p.startswith(path + "/")})
            if children:
                return 200, [{"name": c, "type": "dir" if any(p.startswith("%s/%s/" % (path, c)) for p in files)
                              else "file"} for c in children]
            return 404, {"message": "Not Found"}
        mm = g(r"/commits/([0-9a-f]{40})/check-runs", rest)
        if method == "GET" and mm:
            runs = [c for c in repo.check_runs if c["head_sha"] == mm.group(1)
                    and ("check_name" not in params or c["name"] == params["check_name"])]
            return 200, {"total_count": len(runs), "check_runs": runs}
        if method == "GET" and (rest == "/actions/runs" or g(r"/actions/workflows/([^/]+)/runs", rest)):
            wf = None
            mw = g(r"/actions/workflows/([^/]+)/runs", rest)
            if mw:
                wf = mw.group(1)
            latest: dict = {}
            for run in repo.runs:
                if latest.get(run["id"]) is None or run["run_attempt"] > latest[run["id"]]["run_attempt"]:
                    latest[run["id"]] = run
            out = []
            for run in latest.values():
                if wf and not run["path"].endswith("/" + wf):
                    continue
                if "head_sha" in params and run["head_sha"] != params["head_sha"]:
                    continue
                if "event" in params and run["event"] != params["event"]:
                    continue
                if "branch" in params and run["head_branch"] != params["branch"]:
                    continue
                if "created" in params and run["created_at"][:10] < params["created"].lstrip(">="):
                    continue
                out.append({k: v for k, v in run.items() if k != "jobs"})
            return 200, {"total_count": len(out), "workflow_runs": out}
        mm = g(r"/actions/runs/(\d+)", rest)
        if method == "GET" and mm:
            mine = [r for r in repo.runs if r["id"] == int(mm.group(1))]
            if not mine:
                return 404, {"message": "Not Found"}
            return 200, {k: v for k, v in max(mine, key=lambda r: r["run_attempt"]).items() if k != "jobs"}
        mm = g(r"/actions/runs/(\d+)/jobs", rest)
        if method == "GET" and mm:
            mine = sorted((r for r in repo.runs if r["id"] == int(mm.group(1))), key=lambda r: r["run_attempt"])
            if params.get("filter") != "all":
                mine = mine[-1:]
            jobs = [self.job_view(r, i, j) for r in mine for i, j in enumerate(r["jobs"])]
            return 200, {"total_count": len(jobs), "jobs": jobs}
        mm = g(r"/actions/runs/(\d+)/attempts/(\d+)/jobs", rest)
        if method == "GET" and mm:
            for run in repo.runs:
                if run["id"] == int(mm.group(1)) and run["run_attempt"] == int(mm.group(2)):
                    jobs = [self.job_view(run, i, j) for i, j in enumerate(run["jobs"])]
                    return 200, {"total_count": len(jobs), "jobs": jobs}
            return 404, {"message": "Not Found"}
        mm = g(r"/actions/runs/(\d+)/artifacts", rest)
        if method == "GET" and mm:
            arts = repo.artifacts.get(int(mm.group(1)), [])
            return 200, {"total_count": len(arts), "artifacts": arts}
        mm = g(r"/actions/runs/(\d+)/pending_deployments", rest)
        if method == "GET" and mm:
            for run in repo.runs:
                if run["id"] == int(mm.group(1)):
                    return 200, run.get("pending", [])
            return 404, {"message": "Not Found"}
        if method == "GET" and rest == "/pulls":
            return 200, [p for p in repo.pulls if p.get("state", "open") == "open"
                         and p["base"]["ref"] == params.get("base", p["base"]["ref"])]
        if method == "GET" and rest == "/issues":
            label = params.get("labels")
            return 200, [i for i in repo.issues if i.get("state", "open") == "open"
                         and (label is None or label in [x["name"] for x in i.get("labels", [])])]
        if method == "GET" and rest == "/releases":
            return 200, [self.release_view(repo, r) for r in repo.releases]
        mm = g(r"/releases/tags/(.+)", rest)
        if method == "GET" and mm:
            for rel in repo.releases:
                if rel["tag_name"] == mm.group(1) and not rel["draft"]:
                    return 200, self.release_view(repo, rel)
            return 404, {"message": "Not Found"}
        if method == "GET" and rest == "/releases/latest":
            rel = self.find_release(repo, repo.latest_id) if repo.latest_id else None
            if rel is None or rel["draft"]:
                return 404, {"message": "Not Found"}
            return 200, self.release_view(repo, rel)
        mm = g(r"/releases/(\d+)/assets", rest)
        if method == "GET" and mm:
            rel = self.find_release(repo, int(mm.group(1)))
            if rel is None:
                return 404, {"message": "Not Found"}
            return 200, self.release_view(repo, rel)["assets"]
        mm = g(r"/releases/(\d+)", rest)
        if mm and method in ("GET", "PATCH"):
            rel = self.find_release(repo, int(mm.group(1)))
            if rel is None:
                return 404, {"message": "Not Found"}
            if method == "GET":
                return 200, self.release_view(repo, rel)
            return self._patch_release(repo, rel, body or {})
        if method == "POST" and rest == "/releases":
            rid = next(self.ids)
            rel = {"id": rid, "tag_name": body["tag_name"], "target_commitish": body.get("target_commitish", "main"),
                   "draft": bool(body.get("draft")), "prerelease": bool(body.get("prerelease")), "immutable": False,
                   "author": dict(self.actor),
                   "name": body.get("name", ""), "body": body.get("body", ""), "assets": [],
                   "upload_url": "https://uploads.github.com/repos/%s/releases/%d/assets{?name,label}" % (
                       repo.full_name, rid)}
            repo.releases.append(rel)
            if not rel["draft"]:
                self._publish(repo, rel, body)
            return 201, self.release_view(repo, rel)
        mm = g(r"/releases/assets/(\d+)", rest)
        if method == "DELETE" and mm:
            for rel in repo.releases:
                for a in list(rel["assets"]):
                    if a["id"] == int(mm.group(1)):
                        rel["assets"].remove(a)
                        return 204, None
            return 404, {"message": "Not Found"}
        mm = g(r"/compare/(.+)\.\.\.(.+)", rest)
        if method == "GET" and mm:
            return 200, repo.compares.get((mm.group(1), mm.group(2)), {"commits": [], "files": []})
        mm = g(r"/commits/([0-9a-f]{40})/pulls", rest)
        if method == "GET" and mm:
            return 200, repo.commit_pulls.get(mm.group(1), [])
        return 404, {"message": "Not Found (fake has no route for %s %s)" % (method, rest)}

    def _publish(self, repo: FakeRepo, rel: dict, body: dict) -> None:
        tag = rel["tag_name"]
        if tag not in repo.tags and tag not in repo.annotated:
            sha = repo.resolve(rel["target_commitish"])
            repo.tags[tag] = sha
        rel["immutable"] = repo.immutable_releases
        if body.get("make_latest", "true") == "true":
            repo.latest_id = rel["id"]

    def _patch_release(self, repo: FakeRepo, rel: dict, body: dict):
        publishing = rel["draft"] and body.get("draft") is False
        if publishing and self.hooks.get("before_publish"):
            self.hooks["before_publish"](self, repo, rel)
        for key in ("tag_name", "target_commitish", "name", "body", "prerelease"):
            if key in body:
                rel[key] = body[key]
        if publishing:
            rel["draft"] = False
            self._publish(repo, rel, body)
            if self.hooks.get("after_publish"):
                self.hooks["after_publish"](self, repo, rel)
        elif body.get("make_latest") == "true" and not rel["draft"]:
            repo.latest_id = rel["id"]
        return 200, self.release_view(repo, rel)

    def upload(self, upload_url, name, path, content_type):
        self.log.append(("UPLOAD", upload_url, {"name": name}, None))
        m = re.fullmatch(r"https://uploads\.github\.com/repos/([^/]+/[^/]+)/releases/(\d+)/assets", upload_url)
        if not m or content_type != "application/octet-stream":
            return 400, {"message": "bad upload"}
        repo = self.repos[m.group(1)]
        rel = self.find_release(repo, int(m.group(2)))
        if rel is None:
            return 404, {"message": "Not Found"}
        if any(a["name"] == name for a in rel["assets"]):
            return 422, {"message": "already_exists"}
        with open(path, "rb") as f:
            data = f.read()
        asset = {"id": next(self.ids), "name": name, "size": len(data), "state": "uploaded",
                 "digest": "sha256:" + hashlib.sha256(data).hexdigest(), "content": data}
        rel["assets"].append(asset)
        if self.hooks.get("after_upload"):
            self.hooks["after_upload"](self, repo, rel, asset)
        view = {k: v for k, v in asset.items() if k != "content"}
        return self._lost("UPLOAD", upload_url) or (201, view)


def add_asset(rel: dict, gh: FakeGitHub, name: str, data: bytes, state: str = "uploaded") -> dict:
    asset = {"id": next(gh.ids), "name": name, "size": len(data), "state": state,
             "digest": "sha256:" + hashlib.sha256(data).hexdigest(), "content": data}
    rel["assets"].append(asset)
    return asset


class _BrokenBody(io.BytesIO):
    """An answer whose body breaks off: what http.client raises for a truncated response."""

    def read(self, n=-1):
        raise http.client.IncompleteRead(b"{", 100)


class _WireHandler(urllib.request.BaseHandler):
    handler_order = 100  # before urllib's own HTTPSHandler

    def __init__(self, gh: FakeGitHub):
        self.gh = gh
        self.cut: dict = {}

    def https_open(self, req):
        u = urllib.parse.urlsplit(req.full_url)
        method = req.get_method()
        body = json.loads(req.data) if req.data else None
        status, data = self.gh.request(method, u.path, params=dict(urllib.parse.parse_qsl(u.query)), body=body)
        how = None
        for key in list(self.cut):
            if key[0] == method and re.search(key[1], u.path):
                how = self.cut.pop(key)
                break
        if how == "error-body":
            status = 502
        raw = b"" if data is None else json.dumps(data).encode("utf-8")
        msg = email.message.Message()
        msg["Content-Type"] = "application/json"
        resp = urllib.response.addinfourl(_BrokenBody(raw) if how else io.BytesIO(raw), msg, req.full_url, status)
        resp.msg = "fake"
        return resp


class WireTransport(UrllibTransport):
    """The real UrllibTransport in front of a FakeGitHub (uploads go to the fake directly). `cut[(method, path
    regex)]`, used once: "body" applies the request and its answer's body breaks off; "error-body" applies it and
    answers 502 with a body that breaks off."""

    def __init__(self, gh: FakeGitHub):
        self.handler = _WireHandler(gh)
        self.cut = self.handler.cut
        self.fake = gh
        super().__init__("REL_TEST_NO_TOKEN", sleep=lambda s: None, opener=api_opener(self.handler))

    def upload(self, upload_url, name, path, content_type):
        return self.fake.upload(upload_url, name, path, content_type)


class FakeFetcher:
    """The public-HTTPS seam: raw.githubusercontent.com from the fake's files, release downloads
    from the fake's published assets, and fixed URLs from `urls`."""

    def __init__(self, gh: FakeGitHub):
        self.gh = gh
        self.urls: dict = {}
        self.log: list = []

    def get(self, url, max_bytes, hosts):
        self.log.append(url)
        if url in self.urls:
            value = self.urls[url]
            if isinstance(value, int):
                raise HttpError(value, url)
            if isinstance(value, Exception):
                raise value
            if len(value) > max_bytes:
                from relcore.errors import Refusal
                raise Refusal("too large")
            return value
        m = re.fullmatch(r"https://raw\.githubusercontent\.com/([^/]+/[^/]+)/([^/]+)/(.+)", url)
        if m and m.group(1) in self.gh.repos:
            repo = self.gh.repos[m.group(1)]
            sha = repo.resolve(m.group(2))
            data = repo.files.get(sha, {}).get(urllib.parse.unquote(m.group(3)))
            if data is not None:
                return data
        m = re.fullmatch(r"https://github\.com/([^/]+/[^/]+)/releases/download/([^/]+)/(.+)", url)
        if m and m.group(1) in self.gh.repos:
            repo = self.gh.repos[m.group(1)]
            for rel in repo.releases:
                if rel["tag_name"] == m.group(2) and not rel["draft"]:
                    for a in rel["assets"]:
                        if a["name"] == urllib.parse.unquote(m.group(3)):
                            return a["content"]
        raise HttpError(404, url)

    def digest(self, url, max_bytes, budget=None):
        data = self.get(url, max_bytes, ("github.com",))
        return hashlib.sha256(data).hexdigest(), len(data)
