#!/usr/bin/env bash
# Owner setup via GitHub CLI. Never changes repository visibility.
set -euo pipefail
repo=perrccs/aegis-soc
[[ $(gh api user --jq .login) == perrccs ]] || { echo "Use the repository owner's GitHub CLI session." >&2; exit 1; }
gh api --method PATCH "repos/$repo" -f description="what's actually happening on my server? aegis checks crowdsec alerts, ssh logins and host changes. open a case in vigil or ask ai for a second opinion. no key needed for local checks. still experimental tho" --jq .description
if [[ $(gh api "repos/$repo" --jq .private) == true ]]; then
    echo 'Still private. Run again after publication for reporting and branch rules.'
    exit 0
fi
gh api -X PUT "repos/$repo/private-vulnerability-reporting"
if [[ $(gh api "repos/$repo/branches/main" --jq .protected) == true ]]; then
    echo 'Existing main protections preserved. Check required reviews and CI in Settings.'
    exit 0
fi
gh api -X POST "repos/$repo/rulesets" --input - --jq .name <<'JSON'
{
  "name": "AEGIS main pull requests and CI",
  "target": "branch",
  "enforcement": "active",
  "conditions": {"ref_name":{"include":["refs/heads/main"],"exclude":[]}},
  "rules": [
    {"type":"deletion"},
    {"type":"non_fast_forward"},
    {"type":"pull_request","parameters":{
      "required_approving_review_count":0,
      "dismiss_stale_reviews_on_push":true,
      "require_code_owner_review":false,
      "require_last_push_approval":false,
      "required_review_thread_resolution":true,
      "allowed_merge_methods":["merge","squash","rebase"]
    }},
    {"type":"required_status_checks","parameters":{
      "strict_required_status_checks_policy":true,
      "required_status_checks":[{"context":"go"},{"context":"credentials"}]
    }}
  ]
}
JSON
