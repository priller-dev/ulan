# The app ships ulan inside itself (Tauri's externalBin wants it named for
# the host triple), so it can install the engine without a terminal.
TRIPLE := $(shell rustc -vV | sed -n 's/^host: //p')

# One version for the engine, the command and the app.
VERSION := $(shell cat VERSION)
LDFLAGS := -X ulan/internal/ipc.Version=$(VERSION)

build:
	go build -ldflags "$(LDFLAGS)" -o bin/ulan ./cmd/cli
	mkdir -p desktop/binaries && cp bin/ulan desktop/binaries/ulan-$(TRIPLE)

# Builds are signed with a local self-signed certificate when one exists, so
# the Keychain keeps trusting rebuilt apps; otherwise they are signed ad hoc.
SIGN_ID ?= Dev Code Signing
app: build
	cd desktop && if security find-identity -p codesigning 2>/dev/null | grep -q '"$(SIGN_ID)"'; then \
		APPLE_SIGNING_IDENTITY="$(SIGN_ID)" cargo tauri build --bundles app --config '{"version":"$(VERSION)"}'; \
	else cargo tauri build --bundles app --config '{"version":"$(VERSION)"}'; fi

dev: build
	cd desktop && cargo run

test: build
	go vet ./...
	go test -race ./...
	cd desktop && cargo check --quiet
	/System/Library/Frameworks/JavaScriptCore.framework/Versions/Current/Helpers/jsc -m desktop/tests/setuprules.test.js
	sh scripts/release_test.sh

# Publishes the version in VERSION (GitHub Release and the Homebrew tap).
# release-dry builds dist/ only.
release:
	sh scripts/release.sh

release-dry:
	sh scripts/release.sh -n

.PHONY: build app dev test release release-dry
