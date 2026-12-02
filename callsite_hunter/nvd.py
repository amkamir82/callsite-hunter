"""Search the National Vulnerability Database for a project's CVEs."""

import json
import logging
import re
import time

import requests

log = logging.getLogger(__name__)

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PAGE_SIZE = 2000  # NVD's maximum

# github.com/<owner>/<repo>/commit/<sha>, also .../pull/<n>/commits/<sha>
COMMIT_URL_RE = re.compile(
    r"github\.com/([\w.-]+)/([\w.-]+)/(?:pull/\d+/)?commits?/([0-9a-fA-F]{7,40})\b"
)


class NVDError(Exception):
    pass


class NVDSearch:
    """Keyword search over NVD. Requests are spaced to stay within NVD's rate limit:
    5 requests per 30 seconds without an API key, 50 with one."""

    def __init__(self, api_key=None, session=None, timeout=60, max_retries=3,
                 sleep=time.sleep, clock=time.monotonic):
        self.session = session or requests.Session()
        if api_key:
            self.session.headers["apiKey"] = api_key
        self.interval = 0.6 if api_key else 6.0
        self.timeout = timeout
        self.max_retries = max_retries
        self._sleep = sleep
        self._clock = clock
        self._last_request = None

    def search(self, keyword):
        """Return every CVE record whose description matches the keyword."""
        records, start = [], 0
        while True:
            page = self._get({"keywordSearch": keyword, "resultsPerPage": PAGE_SIZE, "startIndex": start})
            records += [v["cve"] for v in page.get("vulnerabilities", [])]
            start += page.get("resultsPerPage", 0)
            if not page.get("resultsPerPage") or start >= page.get("totalResults", 0):
                return records

    def _get(self, params):
        for attempt in range(self.max_retries + 1):
            self._throttle()
            try:
                response = self.session.get(NVD_URL, params=params, timeout=self.timeout)
            except requests.RequestException as e:
                if attempt == self.max_retries:
                    raise NVDError(str(e)) from e
                continue
            if response.status_code == 200:
                return response.json()
            retryable = response.status_code in (403, 429) or response.status_code >= 500
            if retryable and attempt < self.max_retries:
                self._sleep(self.interval * 2 ** (attempt + 1))
                continue
            raise NVDError(f"HTTP {response.status_code} for {params}")
        raise AssertionError("unreachable")

    def _throttle(self):
        if self._last_request is not None:
            wait = self._last_request + self.interval - self._clock()
            if wait > 0:
                self._sleep(wait)
        self._last_request = self._clock()


def cached_search(search, keyword, cache_dir, refresh=False):
    """Search NVD, keeping the raw results in cache_dir so reruns need no network."""
    safe_name = re.sub(r"[^\w.-]", "_", keyword)
    path = cache_dir / f"nvd-{safe_name}.json"
    if path.exists() and not refresh:
        return json.loads(path.read_text())
    records = search.search(keyword)
    cache_dir.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(records))
    return records


def commit_references(record, project):
    """Commit hashes (maybe abbreviated) in the record's references that point at the project."""
    commits = set()
    for ref in record.get("references", []):
        match = COMMIT_URL_RE.search(ref.get("url", ""))
        if match and f"{match[1]}/{match[2]}".lower() == project.name.lower():
            commits.add(match[3].lower())
    return commits
