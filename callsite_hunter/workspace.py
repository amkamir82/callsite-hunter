"""Where each pipeline stage keeps its files.

Everything for one project lives in <root>/<owner>__<repo>/, one folder per stage, so any
stage can be rerun or inspected without redoing the others.
"""

import re
from dataclasses import dataclass
from pathlib import Path

DEFAULT_ROOT = Path("work")

_PROJECT_RE = re.compile(
    r"^(?:https?://github\.com/|git@github\.com:)?([\w.-]+)/([\w.-]+?)(?:\.git)?/?$"
)


@dataclass(frozen=True)
class Project:
    owner: str
    repo: str

    @classmethod
    def parse(cls, text):
        """Accept 'owner/repo' or a GitHub URL."""
        match = _PROJECT_RE.match(text.strip())
        if not match:
            raise ValueError(f"not a GitHub project: {text!r} (expected owner/repo)")
        return cls(*match.groups())

    @property
    def name(self):
        return f"{self.owner}/{self.repo}"

    @property
    def clone_url(self):
        return f"https://github.com/{self.owner}/{self.repo}.git"

    def __str__(self):
        return self.name


class Workspace:
    def __init__(self, project, root=DEFAULT_ROOT):
        self.project = project
        self.dir = Path(root) / f"{project.owner}__{project.repo}"

    @property
    def repo_dir(self):
        """Local clone of the project, with its full commit history."""
        return self.dir / "repo"

    @property
    def collect_dir(self):
        return self.dir / "1-collect"

    @property
    def select_dir(self):
        return self.dir / "2-select"

    @property
    def scan_dir(self):
        return self.dir / "3-scan"

    @property
    def triage_dir(self):
        return self.dir / "4-triage"

    @property
    def verify_dir(self):
        return self.dir / "5-verify"
