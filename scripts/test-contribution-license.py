#!/usr/bin/env python3
"""Unit tests for scripts/check-contribution-license.py."""
from __future__ import annotations

import runpy
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

CHECKER = runpy.run_path(
    str(Path(__file__).with_name("check-contribution-license.py"))
)
DECLARATION = CHECKER["DECLARATION"]
OWNER = "metaneutrons"


def user(login: str) -> dict[str, str]:
    return {"login": login, "type": "Bot" if login.endswith("[bot]") else "User"}


def commit(
    login: str,
    *,
    email: str | None = None,
    trailers: str = "",
    sha: str = "0123456789abcdef",
) -> dict:
    email = email or f"{login}@example.org"
    return {
        "sha": sha,
        "author": user(login),
        "commit": {
            "author": {"name": login, "email": email},
            "message": "fix: exercise checker\n\n" + trailers,
        },
    }


def acceptance(
    login: str,
    *,
    edited: bool = False,
) -> dict[str, object]:
    body = DECLARATION
    return {
        "user": user(login),
        "body": body,
        "created_at": "2026-12-03T14:00:00Z",
        "updated_at": "2026-12-03T14:00:01Z" if edited else "2026-12-03T14:00:00Z",
    }


def pr(
    opener: str,
    commits: list[dict],
    *,
    body: str = "",
    count: int | None = None,
    internal: bool = False,
) -> dict:
    return {
        "user": user(opener),
        "commits": len(commits) if count is None else count,
        "body_html": "",
        "body": body,
        "head": {
            "repo": {"id": 1 if internal else 2},
            "sha": commits[-1]["sha"] if commits else None,
        },
        "base": {"repo": {"id": 1}},
    }


def check(pull, commits, comments, coauthors=None):
    return CHECKER["check"](pull, commits, comments, lambda _: coauthors or {})


class ContributionLicenceTests(unittest.TestCase):
    def test_external_author_needs_authenticated_acceptance_and_signoff(self) -> None:
        c = commit("alice", trailers="Signed-off-by: alice <alice@example.org>")
        self.assertEqual(
            check(
                pr("alice", [c]), [c], [acceptance("alice")]
            ),
            [],
        )

    def test_edit_or_description_cannot_substitute_for_acceptance(self) -> None:
        c = commit("alice", trailers="Signed-off-by: alice <alice@example.org>")
        body = "- [x] " + DECLARATION
        problems = check(pr("alice", [c], body=body), [c], [])
        self.assertTrue(any("unedited CLA comment" in problem for problem in problems))

        problems = check(
            pr("alice", [c]), [c], [acceptance("alice", edited=True)]
        )
        self.assertTrue(any("unedited CLA comment" in problem for problem in problems))

    def test_every_human_commit_author_needs_a_matching_signoff(self) -> None:
        c = commit("alice")
        problems = check(
            pr("alice", [c]), [c], [acceptance("alice")]
        )
        self.assertTrue(any("Signed-off-by" in problem for problem in problems))

    def test_mixed_trailer_block_checks_coauthor_and_signoff(self) -> None:
        c = commit(
            "alice",
            trailers=(
                "Co-authored-by: Bob <bob@example.org>\n"
                "Signed-off-by: alice <alice@example.org>"
            ),
        )
        comments = [
            acceptance("alice"),
            acceptance("bob-account"),
        ]
        problems = check(pr("alice", [c]), [c], comments)
        self.assertTrue(any("co-author Signed-off-by" in problem for problem in problems))

        c["commit"]["message"] += "\nSigned-off-by: Bob <bob@example.org>"
        resolved = {"bob@example.org": "bob-account"}
        self.assertEqual(check(pr("alice", [c]), [c], comments, resolved), [])
        impostor_comments = [acceptance("alice"), acceptance("different-account")]
        self.assertTrue(check(pr("alice", [c]), [c], impostor_comments, resolved))

    def test_coauthor_identity_is_not_exempt_by_name(self) -> None:
        c = commit(
            "alice",
            trailers=(
                "Co-authored-by: Alice Bot <bot@example.org>\n"
                "Signed-off-by: alice <alice@example.org>"
            ),
        )
        problems = check(
            pr("alice", [c]), [c], [acceptance("alice")]
        )
        self.assertTrue(any("GitHub co-author" in problem for problem in problems))

    def test_trailers_inside_code_are_not_signoffs(self) -> None:
        c = commit("alice")
        fence = chr(96) * 3
        c["commit"]["message"] = (
            "fix: exercise checker\n\n" + fence + "\n"
            "Signed-off-by: alice <alice@example.org>\n" + fence
        )
        problems = check(
            pr("alice", [c]), [c], [acceptance("alice")]
        )
        self.assertTrue(any("Signed-off-by" in problem for problem in problems))

    def test_incomplete_commit_api_fails_closed(self) -> None:
        c = commit(
            "alice", trailers="Signed-off-by: alice <alice@example.org>"
        )
        problems = check(
            pr("alice", [c], count=2), [c], [acceptance("alice")]
        )
        self.assertTrue(any("complete commit list" in problem for problem in problems))

    def test_project_owner_is_exempt_on_internal_and_fork_prs(self) -> None:
        c = commit(OWNER)
        for internal in (False, True):
            with self.subTest(internal=internal):
                self.assertEqual(check(pr(OWNER, [c], internal=internal), [c], []), [])

    def test_owner_followup_does_not_exempt_external_author(self) -> None:
        external = commit("alice", sha="external")
        owner = commit(OWNER, sha="owner")
        commits = [external, owner]
        pull = pr("alice", commits)
        problems = check(pull, commits, [acceptance(OWNER)])
        self.assertTrue(any("pull request author" in problem for problem in problems))
        self.assertTrue(any("external needs an unedited CLA" in problem for problem in problems))
        self.assertTrue(any("external needs a matching author Signed-off-by" in problem for problem in problems))
        self.assertFalse(any(problem.startswith("Commit owner") for problem in problems))

        external["commit"]["message"] += "Signed-off-by: maintainer <metaneutrons@example.org>"
        problems = check(pull, commits, [acceptance("alice")])
        self.assertTrue(any("external needs a matching author Signed-off-by" in problem for problem in problems))
        external["commit"]["message"] += "\nSigned-off-by: Alice <alice@example.org>"
        self.assertEqual(check(pull, commits, [acceptance("alice")]), [])
        self.assertEqual(CHECKER["required_accounts"](pull, commits, lambda _: {}), {"alice"})

    def test_external_opener_still_needs_acceptance_with_only_owner_commits(self) -> None:
        c = commit(OWNER)
        pull = pr("alice", [c])
        self.assertTrue(check(pull, [c], [acceptance(OWNER)]))
        self.assertEqual(check(pull, [c], [acceptance("alice")]), [])

    def test_owner_opened_pr_still_checks_external_commit(self) -> None:
        c = commit("alice")
        pull = pr(OWNER, [c], internal=True)
        self.assertTrue(check(pull, [c], [acceptance(OWNER)]))
        c["commit"]["message"] += "Signed-off-by: Alice <alice@example.org>"
        self.assertEqual(check(pull, [c], [acceptance("alice")]), [])

    def test_owner_commit_still_checks_external_coauthor(self) -> None:
        c = commit(OWNER, trailers="Co-authored-by: Alice <alice@example.org>")
        pull = pr(OWNER, [c])
        resolved = {"alice@example.org": "alice"}
        problems = check(pull, [c], [acceptance(OWNER)], resolved)
        self.assertTrue(any("co-author Signed-off-by" in problem for problem in problems))
        self.assertTrue(any("GitHub co-author" in problem for problem in problems))
        c["commit"]["message"] += "\nSigned-off-by: Alice <alice@example.org>"
        self.assertEqual(check(pull, [c], [acceptance("alice")], resolved), [])
        self.assertEqual(CHECKER["required_accounts"](pull, [c], lambda _: resolved), {"alice"})

    def test_owner_coauthor_is_exempt_but_external_author_is_not(self) -> None:
        c = commit("alice", trailers="Co-authored-by: Maintainer <metaneutrons@example.org>")
        pull = pr("alice", [c])
        resolved = {"metaneutrons@example.org": OWNER}
        self.assertTrue(check(pull, [c], [acceptance(OWNER)], resolved))
        c["commit"]["message"] += "\nSigned-off-by: Alice <alice@example.org>"
        self.assertEqual(check(pull, [c], [acceptance("alice")], resolved), [])
        self.assertEqual(CHECKER["required_accounts"](pull, [c], lambda _: resolved), {"alice"})

    def test_project_bot_is_explicitly_exempt_but_unknown_bots_are_not(self) -> None:
        maintainer_commit = commit(OWNER)
        bot_commit = commit("dependabot[bot]")
        bot_pr = pr("dependabot[bot]", [bot_commit], internal=True)
        self.assertEqual(check(bot_pr, [bot_commit], []), [])
        self.assertTrue(check(pr("alice", [bot_commit]), [bot_commit], [acceptance("alice")]))
        release_commits = [bot_commit, maintainer_commit]
        self.assertEqual(
            check(pr("dependabot[bot]", release_commits, internal=True), release_commits, []),
            [],
        )
        unknown_bot = commit("other[bot]")
        self.assertTrue(check(pr("other[bot]", [unknown_bot]), [unknown_bot], []))

    def test_external_opener_must_accept_even_when_only_commit_author_signed(self):
        c = commit("alice", trailers="Signed-off-by: alice <alice@example.org>")
        self.assertTrue(check(pr("bob", [c]), [c], [acceptance("alice")]))
        self.assertEqual(check(pr("bob", [c]), [c], [acceptance("alice"), acceptance("bob")]), [])

    def test_status_uses_current_head_without_waiting_for_a_test_merge(self):
        c = commit("alice", trailers="Signed-off-by: alice <alice@example.org>")
        pull = pr("alice", [c])
        pull["number"] = 1
        pull["state"] = "open"
        pull["base"]["ref"] = "main"
        pull["merge_commit_sha"] = None
        published = []
        responses = {
            "repos/owner/repo/pulls/1/commits?per_page=100": [c],
            "repos/owner/repo/pulls?state=open&base=main&per_page=100": [pull],
            "repos/owner/repo/issues/1/comments?per_page=100": [acceptance("alice")],
        }
        run = CHECKER["run"]
        with patch.dict(run.__globals__, {
            "api": lambda _: pull,
            "pages": responses.__getitem__,
            "history_for": lambda _, accounts: {account: [] for account in accounts},
            "publish": lambda _, sha, state, description: published.append((sha, state)),
        }):
            self.assertEqual(run("owner/repo", 1), 0)
        self.assertEqual(published, [(c["sha"], "pending"), (c["sha"], "success")])

    def test_obsolete_comment_does_not_accept_the_current_cla(self):
        c = commit("alice", trailers="Signed-off-by: alice <alice@example.org>")
        old = acceptance("alice")
        old["body"] = (
            "I accept CONTRIBUTION-LICENSE v1 for my contribution to this pull request, "
            "including Fabian Schmieder's right to use, relicense, and sublicense it "
            "without copyleft."
        )
        self.assertTrue(check(pr("alice", [c]), [c], [old]))
        self.assertEqual(check(pr("alice", [c]), [c], [old, acceptance("alice")]), [])

    def test_publish_uses_the_configured_status_context(self):
        publish = CHECKER["publish"]
        api_mock = Mock()
        with (
            patch.dict(publish.__globals__, {"api": api_mock}),
            patch.dict("os.environ", {"GITHUB_RUN_ID": "1"}),
        ):
            publish("owner/repo", "head", "success", "Verified")
        self.assertIn(f"context={CHECKER['CONTEXT']}", api_mock.call_args.args)


    def test_returning_contributor_must_grant_the_exact_historical_list(self):
        repo = "owner/repo"
        history = {"alice": ["a" * 40, "b" * 40], "bob": []}
        declaration = CHECKER["historical_declaration"](repo, history["alice"])
        accept = CHECKER["accepted_with_history"]
        self.assertEqual(accept([acceptance("alice"), acceptance("bob")], repo, 8, history), {"bob"})
        wrong = dict(acceptance("alice"), body=declaration.replace("b" * 40, "c" * 40))
        self.assertEqual(accept([wrong], repo, 8, history), set())
        full = dict(acceptance("alice"), body=declaration)
        self.assertEqual(accept([full], repo, 8, history), {"alice"})
        self.assertEqual(accept([dict(full, user=user("bob"))], repo, 8, history), set())
        self.assertEqual(accept([dict(full, updated_at="edited")], repo, 8, history), set())

    def test_later_pr_can_link_the_original_grant_from_the_same_author(self):
        repo = "owner/repo"
        history = {"alice": ["a" * 40]}
        original = dict(
            acceptance("alice"),
            body=CHECKER["historical_declaration"](repo, history["alice"]),
            issue_url="https://api.github.com/repos/owner/repo/issues/7",
        )
        followup = dict(
            acceptance("alice"),
            body=DECLARATION + "\n\nPrevious historical grant: https://github.com/owner/repo/pull/7#issuecomment-42",
        )
        accept = CHECKER["accepted_with_history"]
        responses = {
            "repos/owner/repo/issues/comments/42": original,
            "repos/owner/repo/issues/7": {"pull_request": {"url": "test"}},
        }
        with patch.dict(accept.__globals__, {"api": responses.__getitem__}):
            self.assertEqual(accept([followup], repo, 8, history), {"alice"})
            self.assertEqual(accept([followup], repo, 7, history), set())
            original["user"] = user("someone-else")
            self.assertEqual(accept([followup], repo, 8, history), set())

    def test_historical_inventory_paginates_and_includes_coauthors(self):
        def commit_node(sha, *accounts):
            nodes = [{"user": user(account)} for account in accounts]
            return {"oid": sha, "authors": {"nodes": nodes, "totalCount": len(nodes)}}

        def page(nodes, has_next, cursor):
            return {"data": {"repository": {"object": {"history": {
                "nodes": nodes, "pageInfo": {"hasNextPage": has_next, "endCursor": cursor},
            }}}}}

        api = Mock(side_effect=[
            page([commit_node("b", "someone-else", "alice")], True, "page-two"),
            page([commit_node("a", "alice")], False, None),
        ])
        history_for = CHECKER["history_for"]
        with patch.dict(history_for.__globals__, {"api": api}):
            self.assertEqual(history_for("owner/repo", {"alice", "bob"}), {"alice": ["a", "b"], "bob": []})
        self.assertIn("cursor=page-two", api.call_args.args)


    def test_edit_or_deletion_of_original_grant_rechecks_only_linking_prs(self):
        repo = "owner/repo"
        original = CHECKER["historical_declaration"](repo, ["a" * 40])
        proof = DECLARATION + "\n\nPrevious historical grant: https://github.com/owner/repo/pull/7#issuecomment-42"
        lookup = CHECKER["linked_pull_requests"]
        responses = {
            "repos/owner/repo/pulls?state=open&base=main&per_page=100": [
                {"number": 7}, {"number": 8}, {"number": 9}, {"number": 10},
            ],
            "repos/owner/repo/issues/8/comments?per_page=100": [dict(acceptance("alice"), body=proof)],
            "repos/owner/repo/issues/9/comments?per_page=100": [acceptance("alice")],
            "repos/owner/repo/issues/10/comments?per_page=100": [dict(acceptance("alice", edited=True), body=proof)],
        }
        edited = {
            "action": "edited", "comment": {"id": 42, "body": "removed"},
            "changes": {"body": {"from": original}},
        }
        deleted = {"action": "deleted", "comment": {"id": 42, "body": original}}
        with patch.dict(lookup.__globals__, {"pages": responses.__getitem__}):
            self.assertEqual(lookup(repo, 7, edited), [8])
            self.assertEqual(lookup(repo, 7, deleted), [8])
            self.assertEqual(lookup(repo, 7, dict(edited, action="created")), [])


if __name__ == "__main__":
    unittest.main()
