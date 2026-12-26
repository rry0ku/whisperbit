#!/usr/bin/env sh
# Generate a throwaway local Git repository with enough commits to demo
# `whisperbit` Git timestamp steganography (minimum 85 commits for empty payload).
#
# Usage: ./scripts/make_demo_git_repo.sh <target-dir> [num-commits]
set -eu

if [ "$#" -lt 1 ]; then
    echo "usage: $0 <target-dir> [num-commits]" >&2
    exit 1
fi

DIR="$1"
COUNT="${2:-120}"

mkdir -p "$DIR"
git -C "$DIR" init -b main
git -C "$DIR" config user.name "Demo Author"
git -C "$DIR" config user.email "demo@example.com"

base_ts=1700000000
i=0
while [ "$i" -lt "$COUNT" ]; do
    ts=$((base_ts + i * 60 + 37))
    GIT_AUTHOR_DATE="${ts} +0000" \
    GIT_COMMITTER_DATE="${ts} +0000" \
    git -C "$DIR" commit --allow-empty -q -m "demo commit ${i}"
    i=$((i + 1))
done

echo "Created throwaway demo repo at ${DIR} with ${COUNT} commits on branch 'main'."
