#!/usr/bin/env python3
"""Check CLA declarations and publish a status on the verified pull request head."""
from __future__ import annotations

from functools import cache

import json
import os
import re
import subprocess
import sys

CONTEXT = "contribution-licence/v1"
HISTORICAL_BASELINE = "ae442f087c34953db68ac63ce36af528d48f0851"
DECLARATION = (
    "I accept CONTRIBUTION-LICENSE v1 and license my contribution to this pull request "
    "to everyone under Apache-2.0."
)
OWNER = "metaneutrons"
PROJECT_BOTS = {
    "dependabot[bot]",
    "github-actions[bot]",
    "metaneutrons-release-please[bot]",
}
IDENTITY = re.compile(r"([^<>\n]+?)\s*<([^<>\s]+)>")
AUTHOR_QUERY = """
query ($owner: String!, $repo: String!, $sha: String!) {
  repository(owner: $owner, name: $repo) {
    object(expression: $sha) {
      ... on Commit {
        authors(first: 100) {
          totalCount
          nodes { email user { login } }
        }
      }
    }
  }
}
"""


HISTORY_QUERY = """
query ($owner: String!, $repo: String!, $sha: String!, $cursor: String) {
  repository(owner: $owner, name: $repo) {
    object(expression: $sha) {
      ... on Commit {
        history(first: 50, after: $cursor) {
          pageInfo { endCursor hasNextPage }
          nodes {
            oid
            authors(first: 100) { totalCount nodes { user { login } } }
          }
        }
      }
    }
  }
}
"""
HISTORICAL_GRANT = (
    "To the extent that I own or am authorised to license the relevant rights, "
    "I also license my earlier contributions identified by the following commits "
    "to everyone under Apache-2.0, in addition to the licences previously granted."
)
PREVIOUS_GRANT = "Previous historical grant: "


def history_for(repo, accounts):
    if not accounts:
        return {}
    owner, name = repo.split("/")
    history = {account: set() for account in accounts}
    cursor = None
    while True:
        args = [
            "graphql", "-f", f"query={HISTORY_QUERY}", "-f", f"owner={owner}",
            "-f", f"repo={name}", "-f", f"sha={HISTORICAL_BASELINE}",
        ]
        if cursor:
            args.extend(("-f", f"cursor={cursor}"))
        page = api(*args)["data"]["repository"]["object"]["history"]
        for commit in page["nodes"]:
            authors = commit["authors"]
            if authors["totalCount"] != len(authors["nodes"]):
                raise ValueError("GitHub did not return every historical author")
            for author in authors["nodes"]:
                account = login(author["user"])
                if account in history:
                    history[account].add(commit["oid"])
        pagination = page["pageInfo"]
        if not pagination["hasNextPage"]:
            return {account: sorted(shas) for account, shas in history.items()}
        next_cursor = pagination["endCursor"]
        if not next_cursor or next_cursor == cursor:
            raise ValueError("GitHub did not return the next history page")
        cursor = next_cursor


def historical_declaration(repo, shas):
    return "\n\n".join((
        DECLARATION,
        HISTORICAL_GRANT,
        "\n".join(f"- https://github.com/{repo}/commit/{sha}" for sha in shas),
    ))


def comment_body(comment):
    timestamp = comment.get("created_at")
    user = comment.get("user") or {}
    if user.get("type") == "User" and timestamp and timestamp == comment.get("updated_at"):
        return comment["body"].replace("\r\n", "\n").strip()
    return None


def verified_previous_grant(repo, number, account, body, expected):
    prefix = DECLARATION + "\n\n" + PREVIOUS_GRANT
    if not body.startswith(prefix):
        return False
    url = body[len(prefix):]
    match = re.fullmatch(
        rf"https://github\.com/{re.escape(repo)}/pull/([1-9][0-9]*)#issuecomment-([1-9][0-9]*)",
        url,
    )
    if not match or int(match[1]) == number:
        return False
    source = api(f"repos/{repo}/issues/comments/{match[2]}")
    if source.get("issue_url") != f"https://api.github.com/repos/{repo}/issues/{match[1]}":
        return False
    if login(source.get("user")) != account or comment_body(source) != expected:
        return False
    return bool(api(f"repos/{repo}/issues/{match[1]}").get("pull_request"))


def accepted_with_history(comments, repo, number, history):
    accepted = set()
    for comment in comments:
        account = login(comment.get("user"))
        body = comment_body(comment)
        if account not in history or not body:
            continue
        shas = history[account]
        if not shas:
            if body == DECLARATION:
                accepted.add(account)
            continue
        expected = historical_declaration(repo, shas)
        if body == expected or verified_previous_grant(repo, number, account, body, expected):
            accepted.add(account)
    return accepted


def required_accounts(pr, commits, resolve_coauthors):
    accounts = {
        login(author)
        for author in [pr["user"], *(commit["author"] for commit in commits)]
        if not exempt(author, pr)
    }
    for commit in commits:
        entries = list(trailers(commit["commit"]["message"]))
        coauthors = {email for key, email in entries if key == "co-authored-by"}
        if coauthors:
            resolved = resolve_coauthors(commit["sha"])
            accounts.update(
                resolved.get(email, "") for email in coauthors
                if resolved.get(email) != OWNER
            )
    return accounts - {""}


def report_declarations(repo, history, accepted):
    for account, shas in sorted(history.items()):
        if account in accepted:
            continue
        declaration = historical_declaration(repo, shas) if shas else DECLARATION
        message = f"### CLA declaration for {account}\n\n```text\n{declaration}\n```\n"
        print(message)
        summary = os.environ.get("GITHUB_STEP_SUMMARY")
        if summary:
            with open(summary, "a", encoding="utf-8") as file:
                file.write(message + "\n")


def api(*args):
    return json.loads(subprocess.check_output(["gh", "api", *args], text=True))


def pages(path):
    return [item for page in api(path, "--paginate", "--slurp") for item in page]


def login(user):
    return (user or {}).get("login", "").casefold()


def exempt(user, pr):
    account = login(user)
    if account == OWNER:
        return True
    if (pr["head"].get("repo") or {}).get("id") != pr["base"]["repo"]["id"]:
        return False

    opener = login(pr["user"])
    if opener != OWNER and opener not in PROJECT_BOTS:
        return False
    return (user or {}).get("type") == "Bot" and account in PROJECT_BOTS


def acceptance_logins(comments):
    accepted = set()
    for comment in comments:
        timestamp = comment.get("created_at")
        user = comment.get("user") or {}
        if user.get("type") != "User" or not timestamp or timestamp != comment.get("updated_at"):
            continue
        if comment["body"].replace("\r\n", "\n").strip() == DECLARATION:
            accepted.add(login(user))
    return accepted


def trailers(message):
    parts = re.split(r"\n[ \t]*\n", message.rstrip())
    if len(parts) < 2:
        return
    lines = parts[-1].splitlines()
    if not all(re.match(r"^[A-Za-z0-9-]+:", line) for line in lines):
        return
    for line in lines:
        key, _, value = line.partition(":")
        if key.casefold() in {"signed-off-by", "co-authored-by"}:
            identity = IDENTITY.fullmatch(value.strip())
            if not identity:
                raise ValueError(f"Malformed {key} trailer")
            yield key.casefold(), identity[2].casefold()


def coauthor_logins(repo, sha):
    owner, name = repo.split("/")
    data = api(
        "graphql", "-f", f"query={AUTHOR_QUERY}",
        "-f", f"owner={owner}", "-f", f"repo={name}", "-f", f"sha={sha}",
    )
    authors = data["data"]["repository"]["object"]["authors"]
    nodes = authors["nodes"]
    if authors["totalCount"] != len(nodes):
        raise ValueError("GitHub did not return every co-author")
    return {author["email"].casefold(): login(author["user"]) for author in nodes[1:]}


def check_commit(commit, pr, accepted, resolve_coauthors):
    sha = commit["sha"]
    author = commit["author"]
    data = commit["commit"]
    entries = list(trailers(data["message"]))
    signed = {email for key, email in entries if key == "signed-off-by"}
    coauthors = {email for key, email in entries if key == "co-authored-by"}
    if not exempt(author, pr):
        if not login(author) or login(author) not in accepted:
            yield f"Commit {sha[:8]} needs an unedited CLA comment from its GitHub author."
        if data["author"]["email"].casefold() not in signed:
            yield f"Commit {sha[:8]} needs a matching author Signed-off-by trailer."
    if coauthors:
        accounts = resolve_coauthors(sha)
        for email in sorted(coauthors):
            if accounts.get(email) == OWNER:
                continue
            if email not in signed:
                yield f"Commit {sha[:8]} needs a matching co-author Signed-off-by trailer."
            if accounts.get(email) not in accepted:
                yield f"Commit {sha[:8]} needs an unedited CLA comment from each GitHub co-author."


def check(pr, commits, comments, resolve_coauthors, *, accepted=None):
    if len(commits) != pr["commits"] or not commits or commits[-1]["sha"] != pr["head"]["sha"]:
        return ["The complete commit list for the current pull request head is required."]

    if accepted is None:
        accepted = acceptance_logins(comments)
    opener = pr["user"]
    problems = []
    if not exempt(opener, pr) and (not login(opener) or login(opener) not in accepted):
        problems.append("The pull request author must post the unedited CLA comment shown in the check summary.")
    for commit in commits:
        problems.extend(check_commit(commit, pr, accepted, resolve_coauthors))
    return problems


def targets_main(pr):
    return pr["state"] == "open" and pr["base"]["ref"] == "main"


def publish(repo, sha, state, description):
    run_id = os.environ["GITHUB_RUN_ID"]
    api(
        f"repos/{repo}/statuses/{sha}", "--method", "POST",
        "-f", f"state={state}", "-f", f"context={CONTEXT}",
        "-f", f"description={description}",
        "-f", f"target_url=https://github.com/{repo}/actions/runs/{run_id}",
    )


def run(repo, number):
    pr_path = f"repos/{repo}/pulls/{number}"
    comments_path = f"repos/{repo}/issues/{number}/comments?per_page=100"
    pr = api(pr_path)
    if not targets_main(pr):
        print("The pull request is closed or targets a branch other than main.")
        return 0
    head_sha = pr["head"]["sha"]
    publish(repo, head_sha, "pending", "Checking the contribution licence.")
    try:
        comments = pages(comments_path)
        commits = pages(f"{pr_path}/commits?per_page=100")
        @cache
        def resolve_coauthors(commit):
            return coauthor_logins(repo, commit)

        history = history_for(repo, required_accounts(pr, commits, resolve_coauthors))
        accepted = accepted_with_history(comments, repo, number, history)
        report_declarations(repo, history, accepted)
        problems = check(pr, commits, comments, resolve_coauthors, accepted=accepted)
        if not problems:
            open_pulls = pages(f"repos/{repo}/pulls?state=open&base=main&per_page=100")
            if [entry["number"] for entry in open_pulls if entry["head"]["sha"] == head_sha] != [number]:
                problems.append("Use a unique head commit for this pull request.")
            current = api(pr_path)
            if not targets_main(current) or current["head"]["sha"] != head_sha:
                problems.append("The pull request changed during the check.")
            if accepted != accepted_with_history(pages(comments_path), repo, number, history):
                problems.append("The CLA declarations changed during the check.")
        if problems:
            for problem in problems:
                print(f"::error::{problem}")
            publish(repo, head_sha, "failure", "Contribution licence check failed. See CONTRIBUTING.md.")
            return 1
        publish(repo, head_sha, "success", "Contribution licence requirements satisfied.")
        return 0
    except Exception:
        publish(repo, head_sha, "error", "Could not verify the contribution licence.")
        raise


def linked_pull_requests(repo, source_number, event):
    """Find open PRs whose evidence may have changed on another PR."""
    if event.get("action") not in {"edited", "deleted"}:
        return []
    comment = event["comment"]
    old_body = event.get("changes", {}).get("body", {}).get("from", comment["body"])
    if not old_body.replace("\r\n", "\n").strip().startswith(
        DECLARATION + "\n\n" + HISTORICAL_GRANT + "\n\n"
    ):
        return []

    url = f"https://github.com/{repo}/pull/{source_number}#issuecomment-{comment['id']}"
    expected = DECLARATION + "\n\n" + PREVIOUS_GRANT + url
    affected = []
    pulls = pages(f"repos/{repo}/pulls?state=open&base=main&per_page=100")
    for pull in pulls:
        number = pull["number"]
        if number == source_number:
            continue
        comments = pages(f"repos/{repo}/issues/{number}/comments?per_page=100")
        if any(comment_body(item) == expected for item in comments):
            affected.append(number)
    return affected


def run_event(repo, number):
    event_path = os.environ.get("GITHUB_EVENT_PATH")
    affected = []
    if os.environ.get("GITHUB_EVENT_NAME") == "issue_comment" and event_path:
        with open(event_path, encoding="utf-8") as file:
            affected = linked_pull_requests(repo, number, json.load(file))

    result = 0
    for target in [*affected, number]:
        try:
            result |= run(repo, target)
        except Exception as error:
            print(f"Could not verify CLA status for pull request {target}: {error}", file=sys.stderr)
            result = 1
    return result


if __name__ == "__main__":
    raise SystemExit(run_event(sys.argv[1], int(sys.argv[2])))
