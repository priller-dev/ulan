#!/bin/sh
# Publishes the version in VERSION: builds and zips the app, creates the
# GitHub Release and updates the Homebrew tap's cask.
#   scripts/release.sh            build, release, update the tap
#   scripts/release.sh -n         build and write dist/ only, publish nothing
#   scripts/release.sh -tap-only  update the tap for an existing release
# GH, GIT_PUSH, MAKE_APP and CODESIGN name the commands to run (split on
# spaces), so tests can replace them.
set -eu
cd "$(dirname "$0")/.."
ROOT=$PWD
GH=${GH:-gh}
GIT_PUSH=${GIT_PUSH:-git push -q}
MAKE_APP=${MAKE_APP:-make app}
CODESIGN=${CODESIGN:-codesign}
APP_PATH=${APP_PATH:-desktop/target/release/bundle/macos/Ulan.app}
REPO=priller-dev/ulan
TAP=priller-dev/homebrew-ulan
SIGNER="Dev Code Signing"
MODE=${1:-}

die() { echo "release: $*" >&2; exit 1; }

case $MODE in "" | -n | -tap-only) ;; *) die "unknown option $MODE (use -n or -tap-only)" ;; esac

V=$(cat VERSION)
echo "$V" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$' || die "VERSION must look like 1.2.3, not '$V'"
TAG=v$V
ZIP=dist/Ulan-$V-arm64.zip

# Checks, before anything is built or published.
[ "$(git branch --show-current)" = main ] || die "releases are made from main"
[ -z "$(git status --porcelain)" ] || die "commit or remove your changes first"
# Public commits (the tap's too) use GitHub's private address, set in this repo.
EMAIL=$(git config --local user.email || true)
NAME=$(git config --local user.name || git config user.name || true)
case $EMAIL in *@users.noreply.github.com) ;; *) die "set this repo's email to your GitHub noreply address first (git config user.email ...)" ;; esac
[ -n "$NAME" ] || die "set your git user.name first"
if [ "$MODE" != -tap-only ]; then
	if git rev-parse -q --verify "refs/tags/$TAG" > /dev/null; then die "tag $TAG already exists: raise VERSION"; fi
	if $GH release view "$TAG" --repo "$REPO" > /dev/null 2>&1; then die "release $TAG already exists: raise VERSION"; fi
fi
if [ -z "$MODE" ]; then
	remote=$(git ls-remote origin refs/heads/main | cut -f1) || die "can't reach origin"
	[ "$remote" = "$(git rev-parse HEAD)" ] || die "push main first: GitHub's main isn't the commit you'd build"
	[ -z "$(git ls-remote --tags origin "refs/tags/$TAG")" ] || die "tag $TAG already exists on GitHub: raise VERSION"
fi

sha_of() { shasum -a 256 "$1" | cut -d' ' -f1; }

# update_tap commits the cask to a fresh clone of the tap and pushes it. Every
# command names the clone, and each step stops the function on failure: set -e
# doesn't apply in a function called from an if.
update_tap() {
	tap=$(mktemp -d)/tap
	$GH repo clone "$TAP" "$tap" -- -q || return 1
	git -C "$tap" config user.email "$EMAIL" || return 1
	git -C "$tap" config user.name "$NAME" || return 1
	mkdir -p "$tap/Casks" || return 1
	cp "$ROOT/dist/ulan.rb" "$tap/Casks/ulan.rb" || return 1
	git -C "$tap" add Casks/ulan.rb || return 1
	git -C "$tap" commit -qm "ulan $V" || return 1
	(cd "$tap" && $GIT_PUSH) || return 1
}

if [ "$MODE" = -tap-only ]; then
	[ -f "$ZIP" ] && [ -f dist/ulan.rb ] || die "no $ZIP or dist/ulan.rb: run a full release"
	tmp=$(mktemp -d)
	$GH release download "$TAG" --repo "$REPO" -p "*.zip" -D "$tmp" || die "can't download the $TAG zip"
	[ "$(sha_of "$tmp/$(basename "$ZIP")")" = "$(sha_of "$ZIP")" ] || die "the uploaded zip differs from $ZIP: not updating the tap"
	update_tap || die "the tap was not updated"
	echo "Tap updated to $V."
	exit 0
fi

$MAKE_APP
# Only a build signed as usual keeps the Keychain trusting upgrades.
$CODESIGN -dvv "$APP_PATH" 2>&1 | grep -q "^Authority=$SIGNER\$" || die "the app isn't signed with \"$SIGNER\": nothing published"
[ "$("$APP_PATH/Contents/MacOS/ulan" version)" = "Ulan $V" ] || die "the built app isn't version $V: nothing published"
rm -rf dist && mkdir dist
ditto -c -k --keepParent "$APP_PATH" "$ZIP"
SHA=$(sha_of "$ZIP")
sed -e "s/@VERSION@/$V/" -e "s/@SHA256@/$SHA/" packaging/ulan.rb.in > dist/ulan.rb
echo "Built $ZIP ($SHA)"
[ "$MODE" = -n ] && { echo "Dry run: nothing published."; exit 0; }

$GH release create "$TAG" "$ZIP" --repo "$REPO" --target "$(git rev-parse HEAD)" --title "Ulan $V" --notes "Install:

    brew install --cask priller-dev/ulan/ulan
    xattr -dr com.apple.quarantine /Applications/Ulan.app

Upgrade: brew upgrade --cask ulan, then the xattr line again." || die "the release was probably not created; check: gh release list --repo $REPO"

if ! update_tap; then
	echo "release: release $TAG is published; the tap was not updated. Fix it, then run: scripts/release.sh -tap-only" >&2
	exit 1
fi
echo "Released $V: brew install --cask priller-dev/ulan/ulan"
