"""Read the merged pull requests and changed paths for a deployment branch."""
from collectors.github import github
from collectors.github.commits import MAX_PR_PAGES, GhError, SHA_RE
from collectors.runtime import CollectionError
from lib.day_window import parse_time


MERGED_PULLS = """query($owner: String!, $name: String!, $base: String!, $after: String) {
  repository(owner: $owner, name: $name) {
    pullRequests(states: MERGED, baseRefName: $base, first: 50, after: $after,
                 orderBy: {field: UPDATED_AT, direction: DESC}) {
      pageInfo { hasNextPage endCursor }
      nodes { number mergedAt updatedAt mergeCommit { oid } changedFiles commits { totalCount }
              author { login } }
    }
  }
}"""


def merged_pulls(gh, repo, branch, window):
    """Page by update time, preserving unresolved merge revisions in the UTC window."""
    owner, name = repo.split("/")
    start, end = (parse_time(window[key]) for key in ("start", "end"))
    pulls, seen, after, previous = [], set(), None, None
    for _ in range(MAX_PR_PAGES):
        response = gh.graphql(MERGED_PULLS, owner=owner, name=name, base=branch, after=after)
        connection = response["data"]["repository"]["pullRequests"]
        for row in connection["nodes"]:
            number, updated, merged = row["number"], parse_time(row["updatedAt"]), parse_time(row["mergedAt"])
            if number in seen or (previous and previous < updated) or updated < merged:
                raise CollectionError("merged pull request listing changed during collection")
            seen.add(number)
            previous = updated
            if updated < start:
                return pulls, []
            if start <= merged < end:
                pulls.append(row)
        page = connection["pageInfo"]
        if not page["hasNextPage"]:
            return pulls, []
        cursor = page["endCursor"]
        if not cursor or cursor == after:
            raise CollectionError("merged pull request listing returned an invalid cursor")
        after = cursor
    return pulls, ["Merged pull request listing exceeded the page limit"]


def changed_files(gh, repo, number, expected_count):
    """Retain the files read if a large PR reaches the API cap."""
    files, seen = [], set()
    try:
        for row in github.pages(gh, f"repos/{repo}/pulls/{number}/files"):
            if row["filename"] in seen:
                raise CollectionError(f"PR #{number} returned the same changed file twice")
            seen.add(row["filename"])
            files.append(row)
    except github.HistoryLimit:
        return files, [f"PR #{number} changed files exceeded the page limit"]
    if len(files) != expected_count:
        return files, [f"PR #{number} reported {expected_count} changed files but returned {len(files)}"]
    return files, []


def affected_paths(files):
    """A rename affects both the original and the new path."""
    paths = {row["filename"] for row in files}
    paths.update(row["previous_filename"] for row in files if row["status"] == "renamed")
    return sorted(paths)


def parent_revision(gh, target, pull):
    revision = (pull["mergeCommit"] or {}).get("oid") or ""
    if not SHA_RE.fullmatch(revision):
        return None, None
    try:
        row = gh.api(f"repos/{target}/git/commits/{revision}")
    except GhError as error:
        if "HTTP 404" not in str(error):
            raise
        return revision, None
    if row["sha"] != revision or any(not SHA_RE.fullmatch(p["sha"]) for p in row["parents"]):
        raise CollectionError(f"PR #{pull['number']} merge revision could not be verified")
    parents = row["parents"]
    if len(parents) == 2 or (len(parents) == 1 and pull["commits"]["totalCount"] == 1):
        return revision, parents[0]["sha"]
    return revision, None


def submitted_reviews(gh, repo, number):
    """Read review bodies together with authoritative submission and edit timestamps."""
    owner, name = repo.split("/")
    query = f"""query($owner: String!, $name: String!, $after: String) {{
      repository(owner: $owner, name: $name) {{
        pullRequest(number: {number:d}) {{
          reviews(first: 50, after: $after) {{
            pageInfo {{ hasNextPage endCursor }}
            nodes {{ fullDatabaseId id author {{ login }} body state submittedAt lastEditedAt url }}
          }}
        }}
      }}
    }}"""
    after, seen = None, set()
    for _ in range(github.MAX_PAGES):
        response = gh.graphql(query, owner=owner, name=name, after=after)
        pull = response["data"]["repository"]["pullRequest"]
        if pull is None:
            raise CollectionError(f"PR #{number} disappeared while reading reviews")
        connection = pull["reviews"]
        for row in connection["nodes"]:
            if row["id"] in seen:
                raise CollectionError(f"PR #{number} returned the same review twice")
            seen.add(row["id"])
            if row["submittedAt"] and row["state"] not in {"PENDING", "DISMISSED"}:
                yield row
        page = connection["pageInfo"]
        if not page["hasNextPage"]:
            return
        cursor = page["endCursor"]
        if not cursor or cursor == after:
            raise CollectionError(f"PR #{number} review listing returned an invalid cursor")
        after = cursor
    raise github.HistoryLimit(f"PR #{number} review listing exceeded the page limit")
