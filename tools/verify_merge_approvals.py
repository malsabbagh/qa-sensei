"""Read-only preflight; never publishes a check, approves a PR, or merges it."""
import argparse
from datetime import datetime
import json
import re
import subprocess
import sys

REPOSITORIES = {f"malsabbagh/{name}-sensei" for name in ("code", "manager", "qa")}
OWNER = (13791232, "malsabbagh", "User")
REVIEWER = (317764649, "reviewsensei[bot]", "Bot")
APP_ID = 4619866
DECISIONS = {"APPROVED", "CHANGES_REQUESTED", "DISMISSED"}

class Hold(ValueError):
    """No positive verdict without complete, current evidence."""

def fetch_gh(path, pages=False):
    command = ["gh", "api", "--hostname", "github.com", "--method", "GET"]
    if pages:
        command += ["--paginate", "--slurp"]
    output = subprocess.run(command + [path], capture_output=True, text=True, check=True, timeout=45)
    return json.loads(output.stdout)

def actor(record):
    identity = (record["id"], record["login"], record["type"])
    if type(identity[0]) is not int or not identity[0] > 0 or not all(isinstance(v,str) and v for v in identity[1:]):
        raise Hold("Unusable actor identity.")
    return identity

def author(pr, repo, number, head):
    if (pr["number"] != number or pr["state"] != "open" or pr["draft"] is not False
            or pr["base"]["ref"] != "main" or pr["base"]["repo"]["full_name"] != repo
            or pr["head"]["sha"] != head):
        raise Hold("PR must be open, ready for review, and on the expected main/head pair.")
    who = actor(pr["user"])
    if who == REVIEWER:
        raise Hold("The required native reviewer cannot independently approve its own PR.")
    return who

def latest_verdict(reviews, reviewer, head):
    candidates = []
    seen = set()
    for review in reviews:
        if not review.get("user") or actor(review["user"]) != reviewer:
            continue
        state = review["state"]
        if state in {"PENDING", "COMMENTED"}:
            continue
        if state not in DECISIONS or not re.fullmatch("[0-9a-f]{40}", review["commit_id"] or ""):
            raise Hold("Incomplete native review evidence.")
        if review["commit_id"] != head:
            continue
        try:
            time = datetime.fromisoformat(review["submitted_at"].replace("Z", "+00:00"))
        except (AttributeError, ValueError) as exc:
            raise Hold("Cannot order native reviews reliably.") from exc
        rid = review["id"]
        if time.utcoffset() is None or type(rid) is not int or rid < 1:
            raise Hold("Cannot order native reviews reliably.")
        if rid in seen:
            raise Hold("Duplicate native review in paginated inventory.")
        seen.add(rid)
        candidates.append((time, rid, state))
    if not candidates or max(candidates)[2] != "APPROVED":
        raise Hold(f"Missing current native approval from {reviewer[1]}.")
    return max(candidates)[1]

def verify(repo, number, head, fetch=None):
    if repo not in REPOSITORIES or type(number) is not int or number < 1 or not re.fullmatch("[0-9a-f]{40}", head):
        raise Hold("Provide a supported Sensei repository, positive PR number, and full lowercase head SHA.")
    fetch = fetch or fetch_gh
    prefix = f"repos/{repo}"
    path = f"{prefix}/pulls/{number}"
    initial_author = author(fetch(path), repo, number, head)
    review_pages = fetch(path + "/reviews?per_page=100", pages=True)
    if not isinstance(review_pages,list) or not all(isinstance(page,list) for page in review_pages):
        raise Hold("Unusable native review inventory.")
    reviews = [review for page in review_pages for review in page]
    bot_id = latest_verdict(reviews, REVIEWER, head)
    owner_id = None if initial_author == OWNER else latest_verdict(reviews, OWNER, head)

    check_pages = fetch(f"{prefix}/commits/{head}/check-runs?app_id={APP_ID}&check_name=ReviewSensei"
                        "&filter=latest&per_page=100", pages=True)
    matches = [c for page in check_pages for c in page["check_runs"]
               if c["name"] == "ReviewSensei" and c["app"]["id"] == APP_ID
               and c["app"]["slug"] == "reviewsensei" and c["head_sha"] == head]
    if len(matches) != 1 or matches[0]["status"] != "completed" or matches[0]["conclusion"] != "success":
        raise Hold("Expected exactly one successful current-head check from the ReviewSensei App.")
    if author(fetch(path), repo, number, head) != initial_author:
        raise Hold("PR identity changed during the read.")
    return {"repo":repo, "pr":number, "head":head, "author":initial_author[1],
            "native_app_review_id":bot_id, "owner_review_id":owner_id,
            "owner_is_author":initial_author == OWNER}

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", required=True)
    parser.add_argument("--pr", required=True, type=int)
    parser.add_argument("--head", required=True, help="Exact expected commit, not a branch name.")
    args = parser.parse_args(argv)
    try:
        evidence = verify(args.repo, args.pr, args.head)
    except Hold as exc:
        print("HOLD:", exc, file=sys.stderr)
        return 1
    except (OSError, subprocess.SubprocessError, TypeError, ValueError, KeyError, AttributeError):
        print("HOLD: GitHub evidence could not be read or validated.", file=sys.stderr)
        return 1
    print(json.dumps(evidence, sort_keys=True))
    return 0

if __name__ == "__main__":
    sys.exit(main())
