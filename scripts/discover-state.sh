#!/bin/sh
# Carry the fediprobe-discover queue state on a dedicated branch.
#
#   discover-state.sh fetch <output-file>
#       Write the state branch's state.json to <output-file>. When the
#       branch (or the file on it) does not exist yet, write nothing
#       and succeed: that is the first run.
#   discover-state.sh push <state-file>
#       Commit <state-file> as state.json on the state branch and push
#       it. The branch is created as an orphan holding only state.json
#       and a README.md explaining it; later runs add one commit each.
#
# Safety, because CI runs this with a write token:
# - The committed tree is built with git plumbing and contains exactly
#   state.json and README.md, verified before pushing. Nothing else
#   from the working tree can get in.
# - If the state branch already exists but holds anything else (for
#   example it was created from main by mistake), push refuses and
#   changes nothing.
# - No force push. If the branch moved since the fetch, the push
#   fails and the job surfaces it.
# - The state file must parse as JSON with schema 1 and stay small;
#   it is metadata only (see internal/discover/state.go).
#
# Environment: STATE_BRANCH (default discover-state), STATE_REMOTE
# (default origin).
set -eu

branch=${STATE_BRANCH:-discover-state}
remote=${STATE_REMOTE:-origin}
bot_name='github-actions[bot]'
bot_email='41898282+github-actions[bot]@users.noreply.github.com'

readme_text='# discover-state

fediprobe-discover のキュー状態を置く専用ブランチです。週次 CI が
`state.json`（実装名キー・分類・日時・判定分類・件数だけのメタデータ）
をコミットします。応答本文やベクタの下書きはここには入りません。
それらは CI の artifact にだけ残り、人が見て採用します。

このブランチは main と履歴を共有しません。手で編集しないでください。
状態を捨てて最初からやり直すときは、このブランチを削除すれば
次回の CI が作り直します（その間、後回しは効きません）。
'

# branch_head prints the state branch head commit, or nothing when the
# branch does not exist. It fetches the branch tip so the commit and
# its tree are available locally.
branch_head() {
	if git ls-remote --exit-code "$remote" "refs/heads/$branch" >/dev/null 2>&1; then
		git fetch --quiet --depth=1 "$remote" "refs/heads/$branch"
		git rev-parse FETCH_HEAD
	fi
}

# check_tree <commit>: the tree must hold only state.json and
# README.md, and state.json must be there.
check_tree() {
	files=$(git ls-tree --name-only "$1" | tr '\n' ' ')
	for f in $files; do
		case "$f" in
		state.json | README.md) ;;
		*)
			echo "discover-state: $branch holds $f, refusing to touch it" >&2
			return 1
			;;
		esac
	done
	case " $files " in
	*" state.json "*) ;;
	*)
		echo "discover-state: $branch has no state.json, refusing to touch it" >&2
		return 1
		;;
	esac
}

cmd_fetch() {
	out=$1
	head=$(branch_head)
	if [ -z "$head" ]; then
		echo "discover-state: no $branch branch yet, first run"
		return 0
	fi
	if git cat-file -e "$head:state.json" 2>/dev/null; then
		git show "$head:state.json" >"$out"
		echo "discover-state: state fetched from $branch"
	else
		echo "discover-state: $branch has no state.json, running without state"
	fi
}

cmd_push() {
	state_file=$1
	if [ ! -f "$state_file" ]; then
		echo "discover-state: $state_file does not exist" >&2
		return 1
	fi
	size=$(wc -c <"$state_file")
	if [ "$size" -gt 5242880 ]; then
		echo "discover-state: $state_file is $size bytes, too large for metadata" >&2
		return 1
	fi
	# The state is metadata only by construction in the discover
	# command; this is a second lock on the door before a bot commit.
	python3 - "$state_file" <<'PYEOF'
import json, sys
with open(sys.argv[1], encoding="utf-8") as f:
    state = json.load(f)
if state.get("schema") != 1 or not isinstance(state.get("entries"), list):
    sys.exit("discover-state: state file is not schema 1")
allowed = {"key", "name", "class", "verdict", "hosts",
           "undetermined_attempts", "first_seen", "last_seen",
           "last_probed_at", "last_attempt_at", "deferred_until"}
for e in state["entries"]:
    extra = set(e) - allowed
    if extra:
        sys.exit(f"discover-state: state entry has unexpected fields {sorted(extra)}")
recheck_allowed = {"key", "name", "known_verdict", "observed_verdict",
                   "result", "known_version", "observed_version",
                   "last_checked_at", "last_attempt_at", "attempts"}
for e in state.get("rechecks", []):
    extra = set(e) - recheck_allowed
    if extra:
        sys.exit(f"discover-state: state recheck has unexpected fields {sorted(extra)}")
PYEOF

	head=$(branch_head)
	if [ -n "$head" ]; then
		check_tree "$head"
	fi

	state_blob=$(git hash-object -w "$state_file")
	readme_blob=$(printf '%s' "$readme_text" | git hash-object -w --stdin)
	tree=$(printf '100644 blob %s\tREADME.md\n100644 blob %s\tstate.json\n' \
		"$readme_blob" "$state_blob" | git mktree)

	# Verify the tree we are about to push holds exactly the two files.
	files=$(git ls-tree --name-only "$tree" | tr '\n' ' ')
	if [ "$files" != "README.md state.json " ]; then
		echo "discover-state: built tree holds: $files" >&2
		return 1
	fi

	if [ -n "$head" ] && [ "$(git rev-parse "$head^{tree}")" = "$tree" ]; then
		echo "discover-state: state unchanged, nothing to commit"
		return 0
	fi

	export GIT_AUTHOR_NAME=$bot_name GIT_AUTHOR_EMAIL=$bot_email
	export GIT_COMMITTER_NAME=$bot_name GIT_COMMITTER_EMAIL=$bot_email
	if [ -n "$head" ]; then
		commit=$(git commit-tree "$tree" -p "$head" -m "discover のキュー状態を更新する")
	else
		commit=$(git commit-tree "$tree" -m "discover のキュー状態を置く専用ブランチを作る")
	fi
	# No force: if the branch moved since the fetch, this fails and
	# the job shows it instead of overwriting someone else's state.
	git push "$remote" "$commit:refs/heads/$branch"
	echo "discover-state: state pushed to $branch ($commit)"
}

case "${1:-}" in
fetch) cmd_fetch "$2" ;;
push) cmd_push "$2" ;;
*)
	echo "usage: discover-state.sh fetch <output-file> | push <state-file>" >&2
	exit 2
	;;
esac
