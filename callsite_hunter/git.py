"""Small wrappers around the git command line."""

import subprocess


class GitError(Exception):
    pass


def run(repo_dir, *args):
    result = subprocess.run(["git", "-C", str(repo_dir), *args], capture_output=True, text=True)
    if result.returncode != 0:
        raise GitError(f"git {' '.join(args)}: {result.stderr.strip()}")
    return result.stdout


def clone_or_update(url, dest):
    """Clone the project, or fetch new commits if it is already cloned.

    The clone skips file contents (--filter=blob:none): git downloads them only when a
    later stage reads them, so even large projects clone quickly.
    """
    if (dest / ".git").exists():
        run(dest, "fetch", "--quiet", "--prune", "--tags", "origin")
    else:
        dest.parent.mkdir(parents=True, exist_ok=True)
        result = subprocess.run(
            ["git", "clone", "--quiet", "--filter=blob:none", "--no-checkout", url, str(dest)],
            capture_output=True, text=True,
        )
        if result.returncode != 0:
            raise GitError(f"git clone {url}: {result.stderr.strip()}")


def resolve_commit(repo_dir, rev):
    """Return the full hash of a commit, or None if the repository doesn't have it."""
    try:
        return run(repo_dir, "rev-parse", "--verify", "--quiet", f"{rev}^{{commit}}").strip()
    except GitError:
        return None


def commit_messages(repo_dir):
    """Yield (hash, message) for every commit on every branch."""
    out = run(repo_dir, "log", "--all", "--format=%H%x00%B%x1e")
    for entry in out.split("\x1e"):
        entry = entry.strip("\n")
        if entry:
            sha, _, message = entry.partition("\x00")
            yield sha, message


def changed_files(repo_dir, sha):
    """Files a commit changes compared with its parent. Merge commits give an empty list."""
    out = run(repo_dir, "diff-tree", "--no-commit-id", "--name-only", "-r", sha)
    return [line for line in out.splitlines() if line]


def is_merge(repo_dir, sha):
    return len(run(repo_dir, "rev-list", "--parents", "-n", "1", sha).split()) > 2


def default_branch_contains(repo_dir, sha):
    """Is the commit part of the default branch's history?"""
    result = subprocess.run(
        ["git", "-C", str(repo_dir), "merge-base", "--is-ancestor", sha, "origin/HEAD"],
        capture_output=True,
    )
    return result.returncode == 0


def merged_commits(repo_dir, sha):
    """The non-merge commits a merge commit brought in (for a pull request: its commits)."""
    out = run(repo_dir, "rev-list", "--no-merges", f"{sha}^1..{sha}^2")
    return out.split()


def patch_id(repo_dir, sha):
    """An ID of the commit's change itself: the same patch on two branches gets the same ID."""
    diff = run(repo_dir, "show", "--format=", sha)
    result = subprocess.run(["git", "-C", str(repo_dir), "patch-id", "--stable"],
                            input=diff, capture_output=True, text=True)
    return result.stdout.split()[0] if result.stdout else sha


def commit_time(repo_dir, sha):
    return int(run(repo_dir, "log", "-1", "--format=%ct", sha))
