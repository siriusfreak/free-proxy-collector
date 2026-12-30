#!/usr/bin/env bash
# Builds the branch the public repository is created from: one commit with no
# parent, holding the tree of a source branch minus the paths listed below.
# The history of the source branch is never part of it.
#
#   tools/oss-export.sh [--test] [source-ref]     (source-ref defaults to serve)
#
#   --test    also run gofmt, go vet and go test -race on the exported tree
#
# Environment:
#   OSS_BRANCH   the branch to write (default oss); replaced on every run
#   OSS_MESSAGE  the commit message (default below)
#   OSS_AUTHOR_NAME, OSS_AUTHOR_EMAIL
#                author and committer of the commit (default: git config); the
#                identity and the message are scanned like the tree, so a
#                private address there stops the export. A GitHub no-reply
#                address (<login>@users.noreply.github.com) keeps it private.
#
# The scan needs the private denylist (OSS_SCAN_DENY, by default
# ~/.config/free-proxy-collector/oss-deny, or OSS_SCAN_DENY_LIST): without one
# the export stops.
#
# The work tree, the index and the source branch are left alone: the commit
# is made from a temporary index, and the scan and the tests run on a copy of
# the exported tree in a temporary directory. Nothing is pushed. To publish:
#
#   git push <public-remote> oss:main
#
# Every run makes a new commit (a new date), so run it once the tree is final.
set -euo pipefail

run_tests=false
src=serve
for a in "$@"; do
	case "$a" in
	--test) run_tests=true ;;
	-h | --help)
		sed -n '2,24p' "$0" | sed 's/^# \{0,1\}//'
		exit 0
		;;
	-*)
		echo "oss-export: unknown flag $a" >&2
		exit 2
		;;
	*) src="$a" ;;
	esac
done
branch="${OSS_BRANCH:-oss}"
message="${OSS_MESSAGE:-free-proxy-collector: first public release}"

# Paths of the source tree that never go public. The tree is the committed
# one, so ignored files (config/config.yaml with its key, res.json, .local/)
# are not in it to begin with; this list is for what is committed but private.
exclude=(
	AGENTS.md
	CLAUDE.md
	.claude
	.idea
	.local
	paseo.json
)

root="$(git rev-parse --show-toplevel)"
cd "$root"

default_deny="${XDG_CONFIG_HOME:-$HOME/.config}/free-proxy-collector/oss-deny"
if [ -z "${OSS_SCAN_DENY:-}" ] && [ -f "$default_deny" ]; then
	export OSS_SCAN_DENY="$default_deny"
fi
if [ -n "${OSS_SCAN_DENY:-}" ]; then
	OSS_SCAN_DENY="$(cd "$(dirname "$OSS_SCAN_DENY")" && pwd)/$(basename "$OSS_SCAN_DENY")"
	export OSS_SCAN_DENY
fi

if [ "$branch" = "$src" ]; then
	echo "oss-export: OSS_BRANCH must differ from the source ($src)" >&2
	exit 2
fi
src_commit="$(git rev-parse --verify "$src^{commit}")"
if git rev-parse --verify --quiet "refs/heads/$branch" >/dev/null; then
	parents="$(git rev-list --parents -n 1 "refs/heads/$branch" | wc -w)"
	if [ "$parents" -ne 1 ]; then
		echo "oss-export: branch $branch exists and has history; it is not one this script made. Remove it or set OSS_BRANCH." >&2
		exit 2
	fi
fi

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

# The tree: the source's, minus the excluded paths, through an index of its own.
export GIT_INDEX_FILE="$tmp/index"
git read-tree "$src_commit"
for p in "${exclude[@]}"; do
	git rm -r --cached --quiet --ignore-unmatch -- "$p"
done
tree="$(git write-tree)"
unset GIT_INDEX_FILE

# A copy of it, to scan and test exactly what will be published.
mkdir "$tmp/tree"
git archive "$tree" | tar -x -C "$tmp/tree"
echo "oss-export: scanning the exported tree" >&2
(cd "$tmp/tree" && go run ./tools/ossscan -require-deny .)

if $run_tests; then
	echo "oss-export: gofmt, go vet, go test -race on the exported tree" >&2
	(
		cd "$tmp/tree"
		out="$(gofmt -l .)"
		if [ -n "$out" ]; then
			echo "gofmt wants to rewrite:" >&2
			echo "$out" >&2
			exit 1
		fi
		go vet ./...
		go test -race ./...
	)
fi

# The identity and the message are published too.
if [ -n "${OSS_AUTHOR_NAME:-}" ]; then
	export GIT_AUTHOR_NAME="$OSS_AUTHOR_NAME" GIT_COMMITTER_NAME="$OSS_AUTHOR_NAME"
fi
if [ -n "${OSS_AUTHOR_EMAIL:-}" ]; then
	export GIT_AUTHOR_EMAIL="$OSS_AUTHOR_EMAIL" GIT_COMMITTER_EMAIL="$OSS_AUTHOR_EMAIL"
fi
mkdir "$tmp/meta"
{
	git var GIT_AUTHOR_IDENT | sed 's/ [0-9]* [-+][0-9]*$//'
	git var GIT_COMMITTER_IDENT | sed 's/ [0-9]* [-+][0-9]*$//'
	printf '%s\n' "$message"
} >"$tmp/meta/commit.txt"
echo "oss-export: scanning the commit's identity and message" >&2
if ! (cd "$root" && go run ./tools/ossscan -require-deny "$tmp/meta"); then
	echo "oss-export: the author, committer or message holds something private; set OSS_AUTHOR_EMAIL (for example <login>@users.noreply.github.com) or OSS_MESSAGE" >&2
	exit 1
fi

commit="$(git commit-tree "$tree" -m "$message")"
old="$(git rev-parse --verify --quiet "refs/heads/$branch" || true)"
git update-ref -m "oss-export from $src_commit" "refs/heads/$branch" "$commit" ${old:+"$old"}
# The replaced commit must not stay reachable through the reflog: it may be
# the tree a finding was fixed in.
git reflog expire --expire=now "refs/heads/$branch"

echo "oss-export: $branch = $commit (tree $tree, from $src ${src_commit:0:12}, no parent)" >&2
if [ -n "$old" ]; then
	echo "oss-export: it replaced $old" >&2
fi
echo "oss-export: publish with: git push <public-remote> $branch:main" >&2
