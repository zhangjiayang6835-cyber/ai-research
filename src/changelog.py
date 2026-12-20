"""Structured git changelog generator.

Parses git commit history and generates a structured CHANGELOG following
conventional commit format (feat, fix, docs, etc.).
"""

import re
import subprocess
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class Commit:
    """Represents a parsed git commit."""

    hash: str
    message: str
    type: Optional[str] = None
    scope: Optional[str] = None
    body: Optional[str] = None
    breaking: bool = False


@dataclass
class ChangelogEntry:
    """Represents a changelog section."""

    title: str
    commits: list[Commit] = field(default_factory=list)


class ChangelogGenerator:
    """Generates a structured changelog from git history."""

    TYPE_ORDER = ["feat", "fix", "docs", "style", "refactor", "perf", "test", "build", "ci", "chore", "revert"]
    TYPE_TITLES = {
        "feat": "Features",
        "fix": "Bug Fixes",
        "docs": "Documentation",
        "style": "Styles",
        "refactor": "Code Refactoring",
        "perf": "Performance Improvements",
        "test": "Tests",
        "build": "Build System",
        "ci": "Continuous Integration",
        "chore": "Chores",
        "revert": "Reverts",
    }

    CONVENTIONAL_COMMIT_RE = re.compile(
        r"^(?P<type>\w+)(?:\((?P<scope>[^)]+)\))?(?P<breaking>!)?: (?P<message>.+)$"
    )

    def __init__(self, repo_path: str = "."):
        self.repo_path = repo_path

    def _run_git(self, *args: str) -> str:
        """Run a git command and return stdout."""
        result = subprocess.run(
            ["git", *args],
            cwd=self.repo_path,
            capture_output=True,
            text=True,
        )
        if result.returncode != 0:
            raise RuntimeError(f"git command failed: {result.stderr.strip()}")
        return result.stdout.strip()

    def get_commits(self, since: Optional[str] = None, until: Optional[str] = None) -> list[Commit]:
        """Fetch and parse commits from git history."""
        args = ["log", "--format=%H%x00%s", "--reverse"]
        if since:
            args.extend([f"--since={since}"])
        if until:
            args.extend([f"--until={until}"])

        result = subprocess.run(
            ["git", *args],
            cwd=self.repo_path,
            capture_output=True,
            text=True,
        )
        if result.returncode != 0:
            # No commits yet or other git error - return empty list
            return []

        output = result.stdout.strip()
        commits = []

        for line in output.splitlines():
            if not line:
                continue
            parts = line.split("\x00", 1)
            if len(parts) != 2:
                continue
            commit_hash, subject = parts
            commit = self._parse_commit(commit_hash, subject)
            commits.append(commit)

        return commits

    def _parse_commit(self, commit_hash: str, subject: str) -> Commit:
        """Parse a commit subject line into a Commit object."""
        match = self.CONVENTIONAL_COMMIT_RE.match(subject)
        if not match:
            return Commit(hash=commit_hash, message=subject)

        commit_type = match.group("type")
        scope = match.group("scope")
        message = match.group("message")
        breaking = bool(match.group("breaking"))

        return Commit(
            hash=commit_hash,
            message=message,
            type=commit_type,
            scope=scope,
            breaking=breaking,
        )

    def group_commits(self, commits: list[Commit]) -> dict[str, list[Commit]]:
        """Group commits by their type."""
        groups: dict[str, list[Commit]] = {}
        for commit in commits:
            ctype = commit.type or "other"
            groups.setdefault(ctype, []).append(commit)
        return groups

    def generate(self, since: Optional[str] = None, until: Optional[str] = None) -> str:
        """Generate a changelog string from git history."""
        commits = self.get_commits(since=since, until=until)

        if not commits:
            return "# Changelog\n\nNo commits found.\n"

        groups = self.group_commits(commits)

        lines = ["# Changelog", ""]

        # Add unreleased section if there are uncategorized commits
        other_commits = groups.pop("other", [])
        if other_commits:
            lines.append("## Uncategorized")
            lines.append("")
            for commit in other_commits:
                lines.append(f"- {commit.message} ({commit.hash[:7]})")
            lines.append("")

        # Add typed sections in order
        for ctype in self.TYPE_ORDER:
            if ctype in groups:
                title = self.TYPE_TITLES.get(ctype, ctype.title())
                lines.append(f"## {title}")
                lines.append("")
                for commit in groups[ctype]:
                    scope_str = f"({commit.scope})" if commit.scope else ""
                    breaking_str = " !" if commit.breaking else ""
                    lines.append(f"- {commit.type}{scope_str}{breaking_str}: {commit.message} ({commit.hash[:7]})")
                lines.append("")

        # Add any remaining types not in standard order
        for ctype in sorted(groups.keys()):
            title = self.TYPE_TITLES.get(ctype, ctype.title())
            lines.append(f"## {title}")
            lines.append("")
            for commit in groups[ctype]:
                scope_str = f"({commit.scope})" if commit.scope else ""
                breaking_str = " !" if commit.breaking else ""
                lines.append(f"- {commit.type}{scope_str}{breaking_str}: {commit.message} ({commit.hash[:7]})")
            lines.append("")

        return "\n".join(lines)

    def generate_to_file(self, output_path: str, since: Optional[str] = None, until: Optional[str] = None) -> None:
        """Generate changelog and write to file."""
        content = self.generate(since=since, until=until)
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(content)
