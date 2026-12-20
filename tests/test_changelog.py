"""Tests for the structured git changelog generator."""

import os
import subprocess
import tempfile
from pathlib import Path

import pytest

from src.changelog import ChangelogGenerator, Commit


def make_commit(repo_path, message):
    """Helper to create a git commit in a temp repo."""
    subprocess.run(
        ["git", "commit", "--allow-empty", "-m", message],
        cwd=repo_path,
        capture_output=True,
        check=True,
    )


@pytest.fixture
def temp_git_repo():
    """Create a temporary git repo with some conventional commits."""
    with tempfile.TemporaryDirectory() as tmpdir:
        subprocess.run(["git", "init"], cwd=tmpdir, capture_output=True, check=True)
        subprocess.run(
            ["git", "config", "user.email", "test@test.com"],
            cwd=tmpdir,
            capture_output=True,
            check=True,
        )
        subprocess.run(
            ["git", "config", "user.name", "Test User"],
            cwd=tmpdir,
            capture_output=True,
            check=True,
        )

        # Create an initial file
        (Path(tmpdir) / "README.md").write_text("# Test\n")
        subprocess.run(["git", "add", "README.md"], cwd=tmpdir, capture_output=True, check=True)
        subprocess.run(
            ["git", "commit", "-m", "feat: initial project setup"],
            cwd=tmpdir,
            capture_output=True,
            check=True,
        )

        make_commit(repo_path=tmpdir, message="fix: resolve login timeout issue")
        make_commit(repo_path=tmpdir, message="docs: update API documentation")
        make_commit(repo_path=tmpdir, message="feat!: breaking change to auth")
        make_commit(repo_path=tmpdir, message="just a regular commit")

        yield tmpdir


def test_parse_conventional_commit():
    gen = ChangelogGenerator()
    commit = gen._parse_commit("abc123", "feat(auth): add login endpoint")
    assert commit.type == "feat"
    assert commit.scope == "auth"
    assert commit.message == "add login endpoint"
    assert not commit.breaking

    commit = gen._parse_commit("def456", "fix!: change behavior")
    assert commit.type == "fix"
    assert commit.scope is None
    assert commit.message == "change behavior"
    assert commit.breaking

    commit = gen._parse_commit("ghi789", "just a regular commit")
    assert commit.type is None
    assert commit.message == "just a regular commit"


def test_group_commits():
    gen = ChangelogGenerator()
    commits = [
        Commit(hash="a", message="add login", type="feat", scope="auth"),
        Commit(hash="b", message="fix timeout", type="fix"),
        Commit(hash="c", message="update docs", type="docs"),
        Commit(hash="d", message="random change"),
    ]
    groups = gen.group_commits(commits)
    assert "feat" in groups
    assert "fix" in groups
    assert "docs" in groups
    assert "other" in groups
    assert len(groups["feat"]) == 1
    assert len(groups["fix"]) == 1
    assert len(groups["docs"]) == 1
    assert len(groups["other"]) == 1


def test_generate_changelog(temp_git_repo):
    gen = ChangelogGenerator(repo_path=temp_git_repo)
    output = gen.generate()

    assert "# Changelog" in output
    assert "## Features" in output
    assert "## Bug Fixes" in output
    assert "## Documentation" in output
    assert "initial project setup" in output
    assert "resolve login timeout issue" in output
    assert "update API documentation" in output
    assert "breaking change to auth" in output
    assert "Uncategorized" in output
    assert "just a regular commit" in output


def test_generate_empty_repo():
    with tempfile.TemporaryDirectory() as tmpdir:
        subprocess.run(["git", "init"], cwd=tmpdir, capture_output=True, check=True)
        subprocess.run(
            ["git", "config", "user.email", "test@test.com"],
            cwd=tmpdir,
            capture_output=True,
            check=True,
        )
        subprocess.run(
            ["git", "config", "user.name", "Test User"],
            cwd=tmpdir,
            capture_output=True,
            check=True,
        )

        gen = ChangelogGenerator(repo_path=tmpdir)
        output = gen.generate()
        assert "# Changelog" in output
        assert "No commits found" in output
