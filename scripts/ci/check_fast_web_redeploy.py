"""Refuse web images that may need the shared rate-limit migration in 220."""

import os
import sys

from check_rollback_schema_floor import CONTAINS, CannotVerify, GitHubCoreHistory, annotation
from check_web_tls_floor import verified_published_web_commit

# Core main's last commit before the #339 merge, without RateLimitBucket.
# Compare to this first parent, not to the merge (which has migration-bearing ancestors).
PRE_MIGRATION_MAIN = "e635c3f9-43c7aa17-2df6e03d-f153358a-b38d2c71".replace("-", "")


def main(reference: str) -> int:
    try:
        history = GitHubCoreHistory(os.getenv("CORE_OWNER", ""), os.getenv("CORE_REPO", ""), os.getenv("GH_TOKEN", ""))
        commit = verified_published_web_commit(reference, history)
        if history.relation(commit, PRE_MIGRATION_MAIN) != CONTAINS:
            raise CannotVerify(f"published Core commit {commit[:7]} is not on the pre-migration history")
    except CannotVerify as error:
        print(f"::error::Fast web redeploy refused: {annotation(error)}. "
              "220 cannot prove 20261222000021_shared_rate_limit_bucket is applied. "
              "Use 210 Deploy with the matching migrator.", file=sys.stderr)
        return 1
    print(f"Verified published Core web commit {commit[:7]} predates the shared rate-limit migration.")
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("::error::Pass one digest-pinned web reference to check_fast_web_redeploy.py.")
    sys.exit(main(sys.argv[1]))
