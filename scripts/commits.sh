#!/usr/bin/env bash
# Commit messages follow Conventional Commits with a scope from hk.pkl, checked by
# `hk util check-conventional-commit` (the same check as the commit-msg hook).
#
#   commits.sh range [FROM] [TO]   every commit in FROM..TO (TO defaults to HEAD); every commit
#                                  reachable from TO when FROM is empty or not a local commit
#   commits.sh message TEXT        one message, such as a pull request title
#
# Merge commits are skipped. Unlike the commit-msg hook, a range rejects `fixup!`, `squash!` and
# `amend!` commits: they are for a local `git rebase --autosquash`, never for a push.
set -euo pipefail
cd "$(dirname "$0")/.."

scopes=$(pkl eval hk.pkl -x 'hooks["commit-msg"].steps["conventional_commit"].allowed_scopes.join(",")')
msg=$(mktemp)
trap 'rm -f "$msg"' EXIT

check() {
  hk util check-conventional-commit --allowed-scopes="$scopes" "$msg"
}

case "${1:-}" in
  range)
    from=${2:-}
    to=${3:-HEAD}
    if [[ -n "$from" ]] && git rev-parse -q --verify "$from^{commit}" >/dev/null; then
      revs="$from..$to"
    else
      revs=$to
    fi
    bad=0
    while read -r sha; do
      git log -1 --format=%B "$sha" >"$msg"
      subject=$(head -n 1 "$msg")
      if [[ "$subject" =~ ^(fixup|squash|amend)!\  ]]; then
        echo "$sha: autosquash commit: $subject" >&2
        bad=1
      elif ! check; then
        echo "$sha: $subject" >&2
        bad=1
      fi
    done < <(git rev-list --no-merges "$revs")
    exit "$bad"
    ;;
  message)
    [[ $# -eq 2 ]] || { echo "usage: $0 message TEXT" >&2; exit 2; }
    printf '%s\n' "$2" >"$msg"
    check
    ;;
  *)
    echo "usage: $0 range [FROM] [TO] | message TEXT" >&2
    exit 2
    ;;
esac
