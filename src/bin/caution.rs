// SPDX-FileCopyrightText: 2025 Caution SEZC
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

#[tokio::main]
async fn main() -> std::process::ExitCode {
    cli::run_and_report().await
}
