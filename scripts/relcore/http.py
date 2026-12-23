"""Public HTTPS downloads without a token, with size limits and a redirect policy (rule 4.5).

The first URL must be https on one of the caller's hosts. At most 5 redirects follow, each to https on port 443 at
github.com, objects.githubusercontent.com or release-assets.githubusercontent.com, without user info."""
from __future__ import annotations

import hashlib
import http.client
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

from .errors import UNEXPECTED, Refusal

USER_AGENT = "allinoneime-release"
TIMEOUT = 30
MAX_REDIRECTS = 5
DOWNLOAD_SECONDS = 600  # one streamed download's wall-clock budget
RAW_HOSTS = ("raw.githubusercontent.com",)
ASSET_HOSTS = ("github.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com")


class HttpError(Exception):
    def __init__(self, status: int, url: str):
        super().__init__("HTTP %d for %s" % (status, url))
        self.status = status
        self.url = url


class NetworkError(Refusal):
    """A transport failure without an HTTP status (connection, TLS, reset, slow stream): exit 10, unless the
    caller retries (the publish poll does, within its deadline)."""

    def __init__(self, message: str):
        super().__init__(message, UNEXPECTED)


TRANSPORT = (urllib.error.URLError, OSError, http.client.HTTPException)


def host_ok(url: str, hosts: tuple) -> bool:
    try:
        u = urllib.parse.urlsplit(url)
        port = u.port
    except ValueError:
        return False
    return u.scheme == "https" and (u.hostname or "") in hosts and port in (None, 443) \
        and u.username is None and u.password is None


class Redirects(urllib.request.HTTPRedirectHandler):
    max_redirections = MAX_REDIRECTS

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: N802 (stdlib name)
        if not host_ok(newurl, ASSET_HOSTS):
            raise Refusal("refusing a redirect outside github.com and its download hosts")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def opener(*extra) -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(Redirects(), *extra)


def _open(url: str, hosts: tuple, op=None, timeout: float = TIMEOUT):
    if not host_ok(url, hosts):
        raise Refusal("refusing to fetch a URL outside the allowed hosts")
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        return (op or opener()).open(req, timeout=timeout)
    except urllib.error.HTTPError as e:
        if 300 <= e.code < 400:
            raise Refusal("too many redirects (more than %d)" % MAX_REDIRECTS)
        raise HttpError(e.code, url)
    except TRANSPORT as e:
        raise NetworkError("fetch failed for %s (%s)" % (url, type(e).__name__))


def _read(resp, n: int, url: str) -> bytes:
    try:
        return resp.read(n)
    except TRANSPORT as e:
        raise NetworkError("reading %s failed (%s)" % (url, type(e).__name__))


def fetch(url: str, max_bytes: int, hosts: tuple, op=None) -> bytes:
    """GET url. Raises HttpError on 4xx/5xx."""
    with _open(url, hosts, op) as resp:
        data = _read(resp, max_bytes + 1, url)
    if len(data) > max_bytes:
        raise Refusal("%s is larger than %d bytes" % (url, max_bytes))
    return data


def stream_digest(url: str, max_bytes: int, hosts: tuple = ASSET_HOSTS, op=None, budget: float = DOWNLOAD_SECONDS,
                  clock=time.monotonic) -> tuple:
    """(sha256 hex, size) of a download, streamed, within `budget` seconds (at most DOWNLOAD_SECONDS) on a
    monotonic clock. One absolute deadline covers the redirects and every read: the caller waits for the stream in
    a worker thread at most until the deadline (an outer timeout, so a blocked read cannot hold it longer), and a
    stream that ends after the deadline is late, not a digest. The worker stops at its next read."""
    budget = min(budget, DOWNLOAD_SECONDS)
    if budget <= 0:
        raise NetworkError("no time left to download %s" % url)
    end = clock() + budget
    late = "the download of %s took longer than %g s" % (url, budget)
    stop = threading.Event()
    box = {}

    def stream():
        try:
            h = hashlib.sha256()
            size = 0
            with _open(url, hosts, op, min(TIMEOUT, budget)) as resp:
                while True:
                    if stop.is_set() or clock() > end:
                        raise NetworkError(late)
                    chunk = _read(resp, 1 << 20, url)
                    if clock() > end:  # also after the last read (EOF): a late end is no digest
                        raise NetworkError(late)
                    if not chunk:
                        break
                    size += len(chunk)
                    if size > max_bytes:
                        raise Refusal("%s is larger than %d bytes" % (url, max_bytes))
                    h.update(chunk)
            box["digest"] = (h.hexdigest(), size)
        except BaseException as e:  # handed to the caller below
            box["error"] = e
    worker = threading.Thread(target=stream, name="download", daemon=True)
    worker.start()
    worker.join(budget)
    if worker.is_alive():
        stop.set()
        raise NetworkError(late)
    if "error" in box:
        raise box["error"]
    return box["digest"]


class Fetcher:
    """The network seam: tests replace it with an in-memory fake."""

    def get(self, url: str, max_bytes: int, hosts: tuple) -> bytes:
        return fetch(url, max_bytes, hosts)

    def digest(self, url: str, max_bytes: int, budget: float = DOWNLOAD_SECONDS) -> tuple:
        return stream_digest(url, max_bytes, budget=budget)
