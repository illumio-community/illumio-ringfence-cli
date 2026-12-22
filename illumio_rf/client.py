"""Minimal client for the Illumio PCE REST API v2, using only the standard library.

Write guard: only these writes are sent.
  POST   /orgs/{org}/sec_policy/draft/...                      adding to the draft policy
  POST   /orgs/{org}/traffic_flows/async_queries               creating a traffic query
  PUT    /orgs/{org}/traffic_flows/async_queries/{id}/update_rules
  DELETE /orgs/{org}/traffic_flows/async_queries/{id}          deleting a traffic query
Nothing in the draft policy is ever changed or deleted.

The API key is sent only over HTTPS, only to the PCE given in the settings, and never along a redirect.
"""

import base64
import json
import re
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

API_PREFIX = "/api/v2"

_WRITE_METHODS = {"POST", "PUT", "DELETE", "PATCH"}
_ALLOWED_WRITES = {
    "POST": [re.compile(r"^/orgs/\d+/sec_policy/draft/.+"),
             re.compile(r"^/orgs/\d+/traffic_flows/async_queries/?$")],
    # computes draft policy decisions for a finished traffic query
    "PUT": [re.compile(r"^/orgs/\d+/traffic_flows/async_queries/[0-9a-fA-F-]+/update_rules$")],
    # the tool deletes the traffic queries it made once it has the results
    "DELETE": [re.compile(r"^/orgs/\d+/traffic_flows/async_queries/[0-9a-fA-F-]+$")],
}


class PCEError(Exception):
    def __init__(self, message, status=None, body=None):
        super().__init__(message)
        self.status = status
        self.body = body


class WriteBlockedError(PCEError):
    """Raised when a write would go outside the allowed paths."""


def check_write_allowed(method, path):
    method = method.upper()
    if method not in _WRITE_METHODS:
        return
    p = urllib.parse.urlsplit(path).path
    if p.startswith(API_PREFIX):
        p = p[len(API_PREFIX):]
    if ".." in p.split("/") or "%2e" in p.lower():
        raise WriteBlockedError("Write guard: invalid path: {}".format(p))
    if not any(rx.match(p) for rx in _ALLOWED_WRITES.get(method, [])):
        raise WriteBlockedError(
            "Write guard: blocked {} {}. Only adding to the draft policy and traffic queries are allowed"
            .format(method, p))


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Do not follow redirects: urllib would send the Authorization header to the new address too."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class PCEClient:
    def __init__(self, url, org_id, api_key, api_secret,
                 ca_bundle=None, timeout=60, max_retries=3):
        if url.lower().startswith("http://"):
            raise PCEError("The PCE URL must start with https://. The API key is not sent over plain HTTP.")
        if not url.lower().startswith("https://"):
            url = "https://" + url
        self.base = url.rstrip("/")
        self._origin = self._origin_of(self.base)
        self.org_id = int(org_id)
        self.timeout = timeout
        self.max_retries = max_retries
        self.network_waits = (3, 10, 30)  # seconds before retrying a read after a network error
        token = base64.b64encode("{}:{}".format(api_key, api_secret).encode()).decode()
        self._auth = "Basic " + token
        if ca_bundle:
            self._ssl = ssl.create_default_context(cafile=ca_bundle)
        else:
            self._ssl = ssl.create_default_context()
        self._opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=self._ssl), _NoRedirect)

    @staticmethod
    def _origin_of(url):
        u = urllib.parse.urlsplit(url)
        return (u.scheme.lower(), (u.hostname or "").lower(), u.port or (443 if u.scheme.lower() == "https" else 80))

    # ------------------------------------------------------------------ basics
    @property
    def org_path(self):
        return "/orgs/{}".format(self.org_id)

    def _url(self, path, params=None):
        if "://" in path or path.startswith("//"):
            # an href from a plan file or a response may point somewhere else: never send the key there
            if self._origin_of(path) != self._origin:
                raise PCEError("Refused to send a request to {}, which is not the PCE in the settings ({})"
                               .format(path.split("?")[0], self.base))
            url = path
        else:
            if not path.startswith(API_PREFIX):
                path = API_PREFIX + path
            url = self.base + path
        if params:
            q = {k: (json.dumps(v) if isinstance(v, (list, dict)) else v)
                 for k, v in params.items() if v is not None}
            url += ("&" if "?" in url else "?") + urllib.parse.urlencode(q)
        return url

    def _send(self, method, url, body=None, headers=None):
        """Send an HTTP request and return (status, headers dict, text). Tests replace this."""
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("Authorization", self._auth)
        req.add_header("Accept", "application/json")
        if data is not None:
            req.add_header("Content-Type", "application/json")
        for k, v in (headers or {}).items():
            req.add_header(k, v)
        try:
            if self._origin_of(url) != self._origin:
                raise PCEError("Refused to send a request to {}, which is not the PCE in the settings ({})"
                               .format(url.split("?")[0], self.base))
            with self._opener.open(req, timeout=self.timeout) as r:
                return r.status, dict(r.headers.items()), r.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            return e.code, dict(e.headers.items()) if e.headers else {}, \
                e.read().decode("utf-8", "replace")
        except (urllib.error.URLError, OSError) as e:
            reason = getattr(e, "reason", None) or e
            if isinstance(reason, ssl.SSLCertVerificationError):
                # sending again does not help: stop with a clear message
                raise PCEError("{} {} -> the PCE certificate could not be verified: {}. If your PCE uses a "
                               "certificate from an internal CA, set ILLUMIO_CA_BUNDLE to that CA's "
                               "certificate file".format(method, url, reason))
            # no answer: connection refused or reset, timeout, DNS failure
            return 0, {}, str(reason)

    def request(self, method, path, params=None, body=None, headers=None):
        method = method.upper()
        check_write_allowed(method, path)
        url = self._url(path, params)
        for attempt in range(self.max_retries + 1):
            status, resp_headers, text = self._send(method, url, body, headers)
            if attempt >= self.max_retries:
                break
            if status == 429:
                wait = resp_headers.get("Retry-After") or resp_headers.get("retry-after") or 5
                time.sleep(min(float(wait), 60))
                continue
            if status in (0, 502, 503, 504) and method in ("GET", "DELETE"):
                # reads are safe to send again. Writes are not, so they stop with an error
                time.sleep(self.network_waits[min(attempt, len(self.network_waits) - 1)])
                continue
            break
        if status == 0:
            raise PCEError("{} {} -> no answer from the PCE: {}".format(method, url, text), status=0, body=text)
        if status >= 400:
            raise PCEError("{} {} -> HTTP {}: {}".format(method, url, status, text[:500]),
                           status=status, body=text)
        data = None
        if text:
            try:
                data = json.loads(text)
            except ValueError:
                data = text
        return status, resp_headers, data

    def get(self, path, params=None):
        return self.request("GET", path, params=params)[2]

    SYNC_LIMIT = 500  # a normal GET returns at most this many objects

    def get_collection(self, path, params=None, max_results=10000):
        params = dict(params or {})
        params.setdefault("max_results", max_results)
        _, headers, data = self.request("GET", path, params=params)
        data = data or []
        if len(data) >= self.SYNC_LIMIT and len(data) < int(params["max_results"]):
            # the PCE may have stopped at its limit for normal requests: read the whole list
            # as an async job instead
            full = self._get_collection_async(path, params)
            if full is None:
                # rules built from part of a list could pick a wider IP list or miss a policy
                raise PCEError("{}: the PCE returned {} objects, its limit for a normal request, and the rest "
                               "could not be read. Nothing was done; try again later".format(path, len(data)))
            data = full
        # X-Total-Count counts objects before filters such as key= and labels= are applied,
        # so stop only when the result hit max_results.
        total = headers.get("X-Total-Count") or headers.get("x-total-count")
        if len(data) >= int(params["max_results"]) and total and int(total) > len(data):
            raise PCEError("{}: got {} of {} objects. Narrow the filter".format(path, len(data), total))
        return data

    def _strip_api(self, href):
        p = urllib.parse.urlsplit(href).path or href
        return p[len(API_PREFIX):] if p.startswith(API_PREFIX) else p

    def _get_collection_async(self, path, params, timeout=600):
        """Read a whole collection with an async job. Returns None if that does not work."""
        try:
            status, headers, _ = self.request("GET", path, params=params,
                                              headers={"Prefer": "respond-async"})
            loc = headers.get("Location") or headers.get("location")
            if status != 202 or not loc:
                raise PCEError("no async job was started (HTTP {})".format(status))
            job_href = self._strip_api(loc)
            wait = float(headers.get("Retry-After") or headers.get("retry-after") or 1)
            deadline = time.time() + timeout
            while True:
                job = self.get(job_href) or {}
                if job.get("status") in ("done", "failed"):
                    break
                if time.time() > deadline:
                    raise PCEError("the async job timed out: " + job_href)
                time.sleep(min(max(wait, getattr(self, "poll_interval", 1)), 10))
            result = (job.get("result") or {}).get("href")
            if job.get("status") != "done" or not result:
                raise PCEError("the async job ended with {}".format(json.dumps(job)[:300]))
            data = self.get(self._strip_api(result))
            if not isinstance(data, list):
                raise PCEError("the async job result is not a list")
            return data
        except PCEError as e:
            print("[warning] {}: got {} objects, the limit of a normal request, and could not read "
                  "the rest with an async job: {}".format(path, self.SYNC_LIMIT, e), file=sys.stderr)
            return None

    def post(self, path, body):
        return self.request("POST", path, body=body)[2]

    # ------------------------------------------------------------ read APIs
    def labels(self, key=None, value=None):
        params = {}
        if key:
            params["key"] = key
        if value:
            params["value"] = value  # the PCE matches substrings
        return self.get_collection(self.org_path + "/labels", params)

    def find_label(self, key, value):
        """Return the label whose key and value match exactly, or None."""
        for lb in self.labels(key=key, value=value):
            if lb.get("key") == key and lb.get("value") == value:
                return lb
        return None

    def workloads(self, label_hrefs=None, max_results=10000):
        params = {}
        if label_hrefs:
            params["labels"] = [list(label_hrefs)]
        return self.get_collection(self.org_path + "/workloads", params, max_results)

    def rule_sets(self, pversion="draft", name=None):
        params = {"name": name} if name else None
        return self.get_collection(
            "{}/sec_policy/{}/rule_sets".format(self.org_path, pversion), params)

    def services(self, pversion="draft", name=None):
        params = {"name": name} if name else None
        return self.get_collection(
            "{}/sec_policy/{}/services".format(self.org_path, pversion), params)

    def ip_lists(self, pversion="draft", name=None):
        params = {"name": name} if name else None
        return self.get_collection(
            "{}/sec_policy/{}/ip_lists".format(self.org_path, pversion), params)

    def deny_rules(self, rule_set_href):
        """Deny rules of a rule set, including override deny rules."""
        return self.get_collection(rule_set_href.rstrip("/") + "/deny_rules")

    def all_services_href(self):
        for s in self.services(name="All Services"):
            if s.get("name") == "All Services":
                return s["href"]
        raise PCEError("Service 'All Services' not found")

    # ------------------------------------------------------- traffic queries
    def traffic_query(self, sources_include, destinations_include, start_date, end_date,
                      sources_exclude=None, destinations_exclude=None,
                      policy_decisions=None, max_results=100000,
                      query_name="illumio-rf query", poll_interval=None, timeout=600,
                      services_include=None, update_rules=False):
        """Create an async Explorer query, wait for it and return the flows."""
        body = {
            "sources": {"include": sources_include or [[]],
                        "exclude": sources_exclude or []},
            "destinations": {"include": destinations_include or [[]],
                             "exclude": destinations_exclude or []},
            "services": {"include": services_include or [], "exclude": []},
            "sources_destinations_query_op": "and",
            "start_date": start_date,
            "end_date": end_date,
            "policy_decisions": policy_decisions or [],
            "max_results": max_results,
            "query_name": query_name,
        }
        if poll_interval is None:
            poll_interval = getattr(self, "poll_interval", 3)
        deadline = time.time() + timeout
        waits = getattr(self, "retry_waits", (20, 60))  # seconds to wait before each retry
        for attempt in range(1, len(waits) + 2):
            q = self.post(self.org_path + "/traffic_flows/async_queries", body)
            href = q["href"]
            try:
                status = self._wait_for_query(q, href, poll_interval, deadline)
                if status == "completed":
                    if update_rules:
                        self._update_rules(href, poll_interval, deadline)
                    return self.get(href + "/download") or []
                detail = {k: v for k, v in q.items() if k not in ("query_parameters", "href", "status")}
            finally:
                # every query the tool made is deleted, also after a timeout or an error
                self._delete_query(href)
            if status != "failed" or attempt > len(waits):
                raise PCEError("Traffic query ended with status {} after {} tries: {} {}".format(
                    status, attempt, href, json.dumps(detail, ensure_ascii=False)[:500]))
            wait = waits[attempt - 1]
            print("[warning] Traffic query failed. The PCE may be busy, trying again in {} seconds: {}".format(
                wait, href), file=sys.stderr)
            time.sleep(wait)

    def _wait_for_query(self, q, href, poll_interval, deadline):
        """Wait until the query ends. q is updated in place with the last status."""
        status = q.get("status")
        while status not in ("completed", "failed", "killed", "cancelled", "cancel_requested"):
            if time.time() > deadline:
                raise PCEError("Traffic query timed out: " + href)
            time.sleep(poll_interval)
            try:
                got = self.get(href)
            except PCEError as e:
                if e.status != 404:
                    raise
                # the PCE sometimes drops a query while it runs: treat it as failed and retry
                got = {"status": "failed", "error": "the query disappeared from the PCE (HTTP 404)"}
            q.clear()
            q.update(got or {})
            status = q.get("status")
        return status

    def _delete_query(self, href):
        """Delete a traffic query this tool made, so they do not pile up on the PCE."""
        try:
            self.request("DELETE", href)
        except PCEError:
            pass

    def _update_rules(self, href, poll_interval, deadline):
        """Ask the PCE to add draft_policy_decision to the query results.

        The PUT returns 202 and the query's rules field moves from working to completed.
        Policy and workloads are not changed."""
        try:
            self.request("PUT", href + "/update_rules", body={})
        except PCEError as e:
            print("[warning] Could not compute draft policy decisions: {}".format(e), file=sys.stderr)
            return
        while time.time() < deadline:
            q = self.get(href)
            if q.get("rules") in (None, "completed") or str(q.get("rules")).startswith("completed"):
                return
            time.sleep(poll_interval)
        print("[warning] Timed out waiting for draft policy decisions", file=sys.stderr)
