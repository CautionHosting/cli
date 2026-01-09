# SPDX-FileCopyrightText: 2025 Caution SEZC
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

-include .env
export

.PHONY: build 

OUT_DIR := out

build:
	@echo "Building CLI binary..."
	@mkdir -p $(OUT_DIR)
	@docker build -t caution-cli -f Containerfile --target export .
	@docker rm -f cli-extract 2>/dev/null || true
	docker create --name cli-extract caution-cli
	docker cp cli-extract:/caution $(OUT_DIR)/caution
	docker rm cli-extract
	@echo "CLI binary available at $(OUT_DIR)/caution"

install: build
	@./utils/install.sh
