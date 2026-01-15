# SPDX-FileCopyrightText: 2025 Caution SEZC
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

VERSION := 0.1.0-alpha
GIT_REF := $(shell git log -1 --format=%H)
GIT_AUTHOR := $(shell git log -1 --format=%an)
GIT_PUBKEY := $(shell git log -1 --format=%GK)
GIT_TIMESTAMP := $(shell git log -1 --format=%cd --date=iso)
,:=,
export

ifdef REPRODUCE
	include dist/release.env
	export
endif

ifdef NOCACHE
	NO_CACHE := --no-cache
endif

-include .env
export

OUT_DIR := out
BINARY := caution-linux-x86_64
GPG := qubes-gpg-client-wrapper

.DEFAULT_GOAL := build
.PHONY: build clean release sign verify tag reproduce install

## Primary targets

build: $(OUT_DIR)/release.env $(OUT_DIR)/manifest.txt $(OUT_DIR)/$(BINARY)

$(OUT_DIR)/$(BINARY): Containerfile Cargo.toml Cargo.lock $(shell find src -type f) | $(OUT_DIR)
	SOURCE_DATE_EPOCH=1 \
	docker build \
		--progress=plain \
		--build-arg SOURCE_DATE_EPOCH=1 \
		--build-arg VERSION="$(VERSION)" \
		--build-arg GIT_REF="$(GIT_REF)" \
		--build-arg GIT_AUTHOR="$(GIT_AUTHOR)" \
		--build-arg GIT_PUBKEY="$(GIT_PUBKEY)" \
		--build-arg GIT_TIMESTAMP="$(GIT_TIMESTAMP)" \
		$(NO_CACHE) \
		-t caution-cli \
		-f Containerfile \
		--target export \
		.
	@docker rm -f cli-extract 2>/dev/null || true
	docker create --name cli-extract caution-cli
	docker cp cli-extract:/caution $(OUT_DIR)/$(BINARY)
	docker rm cli-extract
	@echo "CLI binary available at $(OUT_DIR)/$(BINARY)"

$(OUT_DIR):
	mkdir -p $@

$(OUT_DIR)/release.env: $(shell git ls-files) | $(OUT_DIR)
	echo 'VERSION=$(VERSION)'              > $(OUT_DIR)/release.env
	echo 'GIT_REF=$(GIT_REF)'             >> $(OUT_DIR)/release.env
	echo 'GIT_AUTHOR=$(GIT_AUTHOR)'       >> $(OUT_DIR)/release.env
	echo 'GIT_PUBKEY=$(GIT_PUBKEY)'       >> $(OUT_DIR)/release.env
	echo 'GIT_TIMESTAMP=$(GIT_TIMESTAMP)' >> $(OUT_DIR)/release.env

$(OUT_DIR)/source.tar.gz: | $(OUT_DIR)
	git archive --format=tar.gz --prefix=caution-$(VERSION)/ -o $@ $(GIT_REF)

$(OUT_DIR)/source.zip: | $(OUT_DIR)
	git archive --format=zip --prefix=caution-$(VERSION)/ -o $@ $(GIT_REF)

$(OUT_DIR)/manifest.txt: $(OUT_DIR)/$(BINARY) $(OUT_DIR)/release.env $(OUT_DIR)/source.tar.gz $(OUT_DIR)/source.zip | $(OUT_DIR)
	openssl sha256 -r \
		$(OUT_DIR)/$(BINARY) \
		$(OUT_DIR)/release.env \
		$(OUT_DIR)/source.tar.gz \
		$(OUT_DIR)/source.zip \
	| sed -e 's| \*$(OUT_DIR)/| |g' -e 's| \./| |g' \
	> $@

## Release, Signing, Verification, and Reproduction Targets

clean:
	rm -rf $(OUT_DIR)

release: clean
	$(MAKE) NOCACHE=1 VERSION=$(VERSION)
	rm -rf dist/*
	mkdir -p dist
	cp $(OUT_DIR)/$(BINARY) $(OUT_DIR)/release.env $(OUT_DIR)/manifest.txt dist/
	@echo ""
	@echo "Release assets in dist/:"
	@ls -lh dist/
	@echo ""
	@echo "Next steps:"
	@echo "  1. make sign"
	@echo "  2. git add dist/ && git commit -m 'Release $(VERSION)'"
	@echo "  3. make tag"
	@echo "  4. git push && git push --tags"
	@echo "  5. Upload dist/* to Codeberg release"

sign:
	@set -e; \
	git config --get user.signingkey 2>&1 >/dev/null || { \
		echo "Error: git user.signingkey is not defined"; \
		exit 1; \
	}; \
	keyid=$$(git config --get user.signingkey); \
	fingerprint=$$(echo "$$keyid" | sed 's/.*\([A-Z0-9]\{16\}\).*/\1/g'); \
	$(GPG) --armor \
		--detach-sig \
		--local-user "$$keyid" \
		--output dist/manifest.$${fingerprint}.asc \
		dist/manifest.txt; \
	cp dist/manifest.$${fingerprint}.asc $(OUT_DIR)/; \
	echo "Signed: dist/manifest.$${fingerprint}.asc (also copied to $(OUT_DIR)/)"

verify: | dist/manifest.txt
	@set -e; \
	for file in dist/manifest.*.asc; do \
		echo "\nVerifying: $${file}\n"; \
		$(GPG) --verify $${file} dist/manifest.txt; \
	done

tag: | dist/release.env
	@set -e; \
	version=$$(grep '^VERSION=' dist/release.env | cut -d= -f2); \
	echo "Creating signed tag v$${version}..."; \
	git tag -s -f "v$${version}" -m "Release $${version}"; \
	echo "Created signed tag: v$${version}"

reproduce: clean | $(OUT_DIR)
	$(MAKE) REPRODUCE=true NOCACHE=1
	diff -q $(OUT_DIR)/manifest.txt dist/manifest.txt
	@echo "Reproduction successful - manifests match"

install: build
	@./utils/install.sh
