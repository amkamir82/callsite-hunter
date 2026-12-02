import unittest

from callsite_hunter.nvd import NVDError, NVDSearch


class FakeResponse:
    def __init__(self, status, body=None):
        self.status_code = status
        self._body = body

    def json(self):
        return self._body


class FakeSession:
    def __init__(self, responses):
        self.responses = list(responses)
        self.headers = {}
        self.calls = []

    def get(self, url, params, timeout):
        self.calls.append(dict(params))
        return self.responses.pop(0)


def page(ids, start, total):
    return FakeResponse(200, {"resultsPerPage": len(ids), "startIndex": start, "totalResults": total,
                              "vulnerabilities": [{"cve": {"id": i}} for i in ids]})


class NVDSearchTest(unittest.TestCase):
    def make(self, responses):
        self.slept = []
        session = FakeSession(responses)
        return NVDSearch(session=session, sleep=self.slept.append, clock=lambda: 0.0), session

    def test_pages_until_done(self):
        search, session = self.make([page(["CVE-1", "CVE-2"], 0, 3), page(["CVE-3"], 2, 3)])
        self.assertEqual([r["id"] for r in search.search("libgd")], ["CVE-1", "CVE-2", "CVE-3"])
        self.assertEqual([c["startIndex"] for c in session.calls], [0, 2])
        self.assertEqual(self.slept, [6.0])  # second request waits for the rate limit

    def test_retries_then_fails(self):
        search, _ = self.make([FakeResponse(503), page(["CVE-1"], 0, 1)])
        self.assertEqual(len(search.search("x")), 1)
        search, _ = self.make([FakeResponse(404)])
        with self.assertRaises(NVDError):
            search.search("x")


if __name__ == "__main__":
    unittest.main()
