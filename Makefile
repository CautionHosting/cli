# SPDX-FileCopyrightText: 2025 Caution SEZC
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

CARGO ?= cargo
CARGO_TARGET_DIR ?= target
OUT_DIR ?= out
# Historical output name retained for utils/install.sh compatibility.
BINARY := caution-linux-x86_64
CAUTION_CLI_GIT_SHA ?= $(shell git rev-parse HEAD)
SOURCE_DATE_EPOCH ?= 1
FEATURES ?=
CARGO_FEATURES := $(if $(FEATURES),--features $(FEATURES))
RELEASE_DIR ?= $(OUT_DIR)/release
GPG ?= gpg
DOCKER ?= docker
export CAUTION_CLI_GIT_SHA SOURCE_DATE_EPOCH CARGO_TARGET_DIR CARGO OUT_DIR FEATURES RELEASE_DIR GPG DOCKER

.DEFAULT_GOAL := build
.PHONY: build build-host build-stagex test lint install install-cli install-cli-host \
	build-cli build-cli-host install-cli-stagex check-release release sign verify reproduce \
	release-cli sign-cli verify-cli reproduce-cli clean test-install test-release test-build-host

# Host builds support the native PC/SC stack. No release artifact is published.
build: build-host

build-host:
	python3 -B utils/build_host.py

build-cli-host: build-host

# Explicit pinned StageX Linux/x86_64 build. Outputs only the exported binary.
build-stagex:
	mkdir -p "$(OUT_DIR)"
	$(DOCKER) buildx build --platform linux/amd64 --target export --provenance=false \
		$(if $(NOCACHE),--no-cache) \
		--build-arg CAUTION_CLI_GIT_SHA="$(CAUTION_CLI_GIT_SHA)" \
		--output "type=local,dest=$(OUT_DIR)/stagex" \
		-f Containerfile .
	install -m 0755 "$(OUT_DIR)/stagex/caution" "$(OUT_DIR)/$(BINARY)"

# Exercise the local crates explicitly, including their unit/integration tests.
test: test-install test-release test-build-host
	$(CARGO) test --locked -p cli $(CARGO_FEATURES)
	$(CARGO) test --locked --manifest-path crates/caution-config/Cargo.toml
	$(CARGO) test --locked --manifest-path crates/environment-heuristics/Cargo.toml

test-install:
	python3 -B -m unittest discover -s tests -p test_install.py

test-release:
	python3 -B -m unittest discover -s tests -p test_release.py

test-build-host:
	python3 -B -m unittest discover -s tests -p test_build_host.py

lint:
	$(CARGO) clippy --locked --all-targets $(CARGO_FEATURES) -- -D warnings
	$(CARGO) clippy --locked --manifest-path crates/caution-config/Cargo.toml --all-targets -- -D warnings
	$(CARGO) clippy --locked --manifest-path crates/environment-heuristics/Cargo.toml --all-targets -- -D warnings

install: build-host
	./utils/install.sh

install-cli install-cli-host: install
build-cli: build-stagex
install-cli-stagex: build-stagex
	./utils/install.sh

# Prepare NEW release assets outside dist. This never tags, commits, or uploads.
# Run only from the reviewed source commit, then reproduce independently.
check-release:
	python3 -B utils/release.py check

release release-cli:
	python3 -B utils/release.py release

sign sign-cli:
	python3 -B utils/release.py sign

verify verify-cli:
	python3 -B utils/release.py verify

reproduce reproduce-cli:
	python3 -B utils/release.py reproduce

clean:
	$(CARGO) clean
	rm -rf $(OUT_DIR)

# Synthetic evidence is confined to the test process. Never install this build.
.PHONY: test-release-local test-smartcard
test-release-local test-smartcard:
	@if [ "$@" = test-smartcard ]; then \
		test -t 0 || { echo "Run test-smartcard in an interactive terminal" >&2; exit 1; }; \
		test -f "$$CARD_CERT" || { echo "Set CARD_CERT to the card's public OpenPGP certificate" >&2; exit 1; }; \
	fi
	CAUTION_UNSAFE_KEY_SERVICE_E2E=1 $(CARGO) test --locked -p cli --lib --features e2e-testing-unsafe \
		secrets::local_release::$(if $(filter test-smartcard,$@),smartcard,software) -- --ignored --exact --nocapture
