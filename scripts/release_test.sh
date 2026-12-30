#!/bin/sh
# Tests scripts/release.sh in a throwaway repo, with fake gh, make app and
# git push that only record what they were asked. Nothing reaches GitHub.
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
FAILS=0
fail() { echo "FAIL: $*"; FAILS=$((FAILS + 1)); }

# setup makes a fresh repo with the release files, on main, committed.
setup() {
	T=$(mktemp -d)
	mkdir -p "$T/repo/scripts" "$T/repo/packaging" "$T/bin"
	cp "$ROOT/scripts/release.sh" "$T/repo/scripts/"
	cp "$ROOT/packaging/ulan.rb.in" "$T/repo/packaging/"
	echo 1.0.0 > "$T/repo/VERSION"
	printf '/dist/\n' > "$T/repo/.gitignore"
	git -C "$T/repo" init -q -b main
	git -C "$T/repo" config user.email "1+test@users.noreply.github.com"
	git -C "$T/repo" config user.name "Test"
	git -C "$T/repo" add -A && git -C "$T/repo" commit -qm init
	git init -q --bare "$T/origin.git"
	git -C "$T/repo" remote add origin "$T/origin.git"
	git -C "$T/repo" push -q origin main
	LOG=$T/log; : > "$LOG"
	cat > "$T/bin/gh" <<'G'
#!/bin/sh
echo "gh $*" >> "$LOG"
case "$1 $2" in
"release view") exit "${VIEW_EXIT:-1}" ;;
"release create") exit "${CREATE_EXIT:-0}" ;;
"repo clone")
	[ "${CLONE_EXIT:-0}" = 0 ] || exit "$CLONE_EXIT"
	git init -q -b main "$4" && git -C "$4" -c user.email=t@t -c user.name=t commit -q --allow-empty -m tap ;;
"release download")
	dir=.; while [ $# -gt 0 ]; do [ "$1" = -D ] && dir=$2; shift; done
	cp "$ASSET" "$dir/" ;;
esac
G
	cat > "$T/bin/push" <<'P'
#!/bin/sh
echo "push $(git show HEAD:Casks/ulan.rb | grep sha256)" >> "$LOG"
exit "${PUSH_EXIT:-0}"
P
	cat > "$T/bin/makeapp" <<'M'
#!/bin/sh
echo "make app" >> "$LOG"
mkdir -p "$APP_PATH/Contents/MacOS"
printf '#!/bin/sh\necho "Ulan %s"\n' "${BUILT_VERSION:-1.0.0}" > "$APP_PATH/Contents/MacOS/ulan"
chmod +x "$APP_PATH/Contents/MacOS/ulan"
M
	cat > "$T/bin/codesign" <<'C'
#!/bin/sh
[ "${SIGNED:-1}" = 1 ] && echo "Authority=Dev Code Signing" >&2
exit 0
C
	chmod +x "$T/bin/"*
	export LOG GH="$T/bin/gh" GIT_PUSH="$T/bin/push" MAKE_APP="$T/bin/makeapp" APP_PATH="$T/Ulan.app" CODESIGN="$T/bin/codesign"
	unset VIEW_EXIT CREATE_EXIT PUSH_EXIT ASSET CLONE_EXIT SIGNED BUILT_VERSION
}
run() { (cd "$T/repo" && sh scripts/release.sh "$@") > "$T/out" 2>&1; }

setup; touch "$T/repo/stray"
run && fail "dirty tree released"
grep -q "make app" "$LOG" && fail "dirty tree built"

setup; git -C "$T/repo" checkout -q -b other
run && fail "released from another branch"

setup; export VIEW_EXIT=0
run && fail "released an existing version"
grep -q "make app" "$LOG" && fail "built for an existing version"

setup; git -C "$T/repo" -c tag.gpgSign=false tag v1.0.0
run && fail "released over a local tag"

setup
run -n || fail "dry run failed: $(cat "$T/out")"
[ -f "$T/repo/dist/ulan.rb" ] || fail "dry run wrote no cask"
ruby -c "$T/repo/dist/ulan.rb" > /dev/null 2>&1 || fail "cask isn't valid Ruby"
sha=$(shasum -a 256 "$T/repo/dist/Ulan-1.0.0-arm64.zip" | cut -d' ' -f1)
grep -q "sha256 \"$sha\"" "$T/repo/dist/ulan.rb" || fail "cask checksum isn't the zip's"
grep -q 'version "1.0.0"' "$T/repo/dist/ulan.rb" || fail "cask version"
grep -v "release view" "$LOG" | grep -q "^gh" && fail "dry run called gh: $(cat "$LOG")"

setup
run || fail "release failed: $(cat "$T/out")"
grep -q "gh release create v1.0.0 dist/Ulan-1.0.0-arm64.zip --repo priller-dev/ulan" "$LOG" || fail "no release created: $(cat "$LOG")"
sha=$(shasum -a 256 "$T/repo/dist/Ulan-1.0.0-arm64.zip" | cut -d' ' -f1)
[ "$(grep -c '^push' "$LOG")" = 1 ] || fail "tap pushed $(grep -c '^push' "$LOG") times"
grep -q "^push.*$sha" "$LOG" || fail "pushed cask has another checksum"

setup; export PUSH_EXIT=1
run && fail "tap failure reported success"
grep -q "is published; the tap was not updated" "$T/out" || fail "tap failure not explained: $(cat "$T/out")"
# finishing the tap afterwards checks the uploaded zip
export PUSH_EXIT=0 ASSET="$T/repo/dist/Ulan-1.0.0-arm64.zip"; : > "$LOG"
run -tap-only || fail "tap-only failed: $(cat "$T/out")"
grep -q "make app" "$LOG" && fail "tap-only rebuilt the app"
grep -q "^push" "$LOG" || fail "tap-only didn't push"
# and refuses when the uploaded zip differs
echo other > "$T/other.zip"; export ASSET="$T/other.zip"; : > "$LOG"
cp "$T/other.zip" "$T/x"; mv "$T/x" "$T/Ulan-1.0.0-arm64.zip"; export ASSET="$T/Ulan-1.0.0-arm64.zip"
run -tap-only && fail "tap-only accepted a different zip"
grep -q "^push" "$LOG" && fail "tap-only pushed for a different zip"

# a failed tap clone must not commit or push anything from the code repo
setup; export CLONE_EXIT=1
before=$(git -C "$T/repo" rev-parse HEAD)
run && fail "failed tap clone reported success"
grep -q "is published; the tap was not updated" "$T/out" || fail "failed clone not explained: $(cat "$T/out")"
grep -q "^push" "$LOG" && fail "pushed after a failed clone"
[ "$(git -C "$T/repo" rev-parse HEAD)" = "$before" ] || fail "committed into the code repo"

# public commits must use the noreply address, set in this repo
setup; git -C "$T/repo" config --unset user.email
run -n && fail "released without a local noreply email"
grep -q "make app" "$LOG" && fail "built without a local noreply email"
setup; git -C "$T/repo" config user.email me@gmail.com
run -n && fail "released with a personal email"

# the release must be of what is on GitHub
setup; git -C "$T/repo" commit -q --allow-empty -m local
run && fail "released unpushed commits"
grep -q "make app" "$LOG" && fail "built unpushed commits"
setup; git -C "$T/repo" -c tag.gpgSign=false tag v1.0.0 && git -C "$T/repo" push -q origin v1.0.0 && git -C "$T/repo" tag -d v1.0.0 > /dev/null
run && fail "released over a tag that exists on GitHub"
setup
run || fail "release failed: $(cat "$T/out")"
grep -q "release create v1.0.0 .*--target $(git -C "$T/repo" rev-parse HEAD)" "$LOG" || fail "release not tied to the built commit: $(cat "$LOG")"

# a build without the signature, or of another version, is not published
setup; export SIGNED=0
run && fail "published an unsigned build"
grep -q "release create" "$LOG" && fail "created a release for an unsigned build"
setup; export BUILT_VERSION=0.9.0
run && fail "published a build of another version"

[ "$FAILS" = 0 ] && echo "release tests ok" || { echo "$FAILS failed"; exit 1; }
