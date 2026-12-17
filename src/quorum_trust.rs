// SPDX-FileCopyrightText: 2026 Caution SEZC
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
#![allow(
    clippy::redundant_field_names,
    reason = "generated {Error}Ctx mirrors trip redundant_field_names"
)]

//! First verified use pins the canonical bundle hash for this Platform and ID.
use crate::{
    ApiClient, output, prompt,
    quorum_init::{InitError, InitErrorCtx},
    quorum_legacy, service_trust,
};
use dterror::{BoxError, CtxError, Location, ResultExt};
use locksmith::bundle::LoadedBundle;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};
use uuid::Uuid;

#[derive(clap::Args, Debug)]
pub(crate) struct Options {
    /// Proofed V1 or V2 bundle whose hash should replace an existing pin.
    #[arg(long, value_name = "BUNDLE.JSON")]
    replace: PathBuf,
    /// Trusted Keymaker policy (otherwise environment, project policy, or saved Platform trust).
    #[arg(long)]
    keymaker_pcr_policy: Option<PathBuf>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum PinStatus {
    NewlyPinned,
    Matches,
}

#[derive(Debug, thiserror::Error, CtxError)]
pub enum TrustError {
    #[error(
        "Bundle {bundle_id} differs from its pinned hash. Pinned {pinned}, presented {presented}. Verify the change independently before running caution quorum trust --replace <bundle.json> [{location}]"
    )]
    BundleReplaced {
        bundle_id: Uuid,
        #[context(borrow = str)]
        pinned: String,
        #[context(borrow = str)]
        presented: String,
        #[location]
        location: Location,
    },
    #[error("saved bundle pins are invalid or belong to a different Platform [{location}]")]
    InvalidPins {
        #[location]
        location: Location,
    },
    #[error("{message} [{location}]")]
    Storage {
        #[context(borrow = str)]
        message: String,
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },
}
use TrustErrorCtx as Ctx;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Record {
    version: u8,
    platform: String,
    hashes: BTreeMap<Uuid, String>,
}

// The record is atomically renamed on update. Lock a separate, stable file
// across the read, comparison (including any confirmation), and replacement.
struct Pins {
    _lock: fs::File,
    path: PathBuf,
    record: Record,
}

impl Pins {
    fn open(platform: &str) -> Result<Self, TrustError> {
        let root = crate::config_dir()
            .with_context(Ctx::storage("resolve CLI configuration directory"))?;
        Self::open_in(&root, platform)
    }

    fn open_in(root: &Path, platform: &str) -> Result<Self, TrustError> {
        let platform = service_trust::platform_key(platform)
            .with_context(Ctx::storage("resolve Platform for bundle pins"))?;
        let dir = service_trust::trust_dir(root, &platform);
        fs::create_dir_all(&dir).with_context(Ctx::storage("create bundle trust directory"))?;
        let lock = fs::File::options()
            .create(true)
            .truncate(false)
            .write(true)
            .open(dir.join("bundles.lock"))
            .with_context(Ctx::storage("open bundle trust lock"))?;
        lock.lock().with_context(Ctx::storage("lock bundle pins"))?;
        let path = dir.join("bundles.json");
        let record: Record = match fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .with_context(Ctx::storage("decode saved bundle pins"))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Record {
                version: 1,
                platform: platform.clone(),
                hashes: BTreeMap::new(),
            },
            Err(e) => return Err(e).with_context(Ctx::storage("read saved bundle pins")),
        };
        if record.version != 1
            || record.platform != platform
            || record
                .hashes
                .values()
                .any(|hash| hex::decode_to_slice(hash, &mut [0; 32]).is_err())
        {
            return Err(TrustError::InvalidPins {
                location: std::panic::Location::caller(),
            });
        }
        Ok(Self {
            _lock: lock,
            path,
            record,
        })
    }

    fn check(&self, bundle_id: Uuid, presented: &str) -> Result<bool, TrustError> {
        let Some(pinned) = self.record.hashes.get(&bundle_id) else {
            return Ok(false);
        };
        if pinned != presented {
            return Err(TrustError::BundleReplaced {
                bundle_id,
                pinned: pinned.clone(),
                presented: presented.to_owned(),
                location: std::panic::Location::caller(),
            });
        }
        Ok(true)
    }

    fn save(mut self, bundle_id: Uuid, hash: String) -> Result<(), TrustError> {
        self.record.hashes.insert(bundle_id, hash);
        service_trust::save_record(&self.path, &self.record)
            .with_context(Ctx::storage("save bundle pins"))
    }

    fn pin_or_check(self, id: Uuid, hash: String) -> Result<PinStatus, TrustError> {
        if self.check(id, &hash)? {
            return Ok(PinStatus::Matches);
        }
        self.save(id, hash)?;
        Ok(PinStatus::NewlyPinned)
    }
}

pub fn pin_or_check(
    platform: &str,
    bundle_id: [u8; 16],
    content_hash: [u8; 32],
) -> Result<PinStatus, TrustError> {
    Pins::open(platform)?.pin_or_check(Uuid::from_bytes(bundle_id), hex::encode(content_hash))
}

pub(crate) fn pin_verified(platform: &str, bundle: &LoadedBundle) -> Result<(), InitError> {
    let Some(id) = bundle.bundle_id() else {
        // ImportedV0 has neither an ID nor a Keymaker proof.
        return Ok(());
    };
    let hash = bundle
        .content_hash()
        .with_context(InitErrorCtx::new("hash verified bundle"))?;
    let mut bytes = [0; 32];
    hex::decode_to_slice(hash, &mut bytes).with_context(InitErrorCtx::new("decode bundle hash"))?;
    pin_or_check(platform, id, bytes).with_context(InitErrorCtx::new(
        "check verified bundle against saved trust",
    ))?;
    Ok(())
}

// Explicitly unverified inspection can never establish new trust.
pub(crate) fn check_unverified(platform: &str, id: [u8; 16], hash: &str) -> Result<(), InitError> {
    Pins::open(platform)
        .and_then(|pins| pins.check(Uuid::from_bytes(id), hash))
        .with_context(InitErrorCtx::new(
            "check unverified bundle against saved trust",
        ))?;
    Ok(())
}

pub(crate) fn run(client: &ApiClient, options: Options) -> Result<(), InitError> {
    let text = fs::read_to_string(options.replace)
        .with_context(InitErrorCtx::new("read replacement bundle"))?;
    let (bundle, _) = quorum_legacy::verify(
        &text,
        false,
        options.keymaker_pcr_policy.as_deref(),
        Some(client),
    )?;
    let id = Uuid::from_bytes(
        bundle
            .bundle_id()
            .ok_or_else(|| InitError::invalid("replacement requires a proofed bundle"))?,
    );
    let hash = bundle
        .content_hash()
        .with_context(InitErrorCtx::new("hash replacement bundle"))?;
    let pins =
        Pins::open(&client.base_url).with_context(InitErrorCtx::new("read saved bundle pins"))?;
    let pinned = pins.record.hashes.get(&id).ok_or_else(|| {
        InitError::invalid("no existing pin for this bundle on the selected Platform")
    })?;
    if pinned == &hash {
        return Err(InitError::invalid("this bundle already matches its pin"));
    }
    output::status(format!(
        "Platform {}\nBundle {id}\nPinned hash     {pinned}\nPresented hash  {hash}\nVerify this change independently. Replacing the pin will reject the previous bundle.",
        pins.record.platform
    ));
    if !prompt::confirm("Replace the pinned bundle hash? [y/N] ")
        .with_context(InitErrorCtx::new("confirm bundle replacement"))?
    {
        return Err(InitError::invalid("bundle replacement cancelled"));
    }
    pins.save(id, hash)
        .with_context(InitErrorCtx::new("replace bundle pin"))?;
    output::success(format!("Updated pin for bundle {id}."));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn concurrent_first_use_accepts_exactly_one_hash() {
        let root = tempfile::tempdir().unwrap();
        let id = Uuid::new_v4();
        let pin = |byte| {
            Pins::open_in(root.path(), "https://example.org/")?
                .pin_or_check(id, hex::encode([byte; 32]))
        };
        let start = std::sync::Barrier::new(2);
        let attempt = |byte| {
            start.wait();
            pin(byte)
        };
        let (first, second) = std::thread::scope(|scope| {
            let first = scope.spawn(|| attempt(1u8));
            let second = attempt(2u8);
            (first.join().unwrap(), second)
        });
        let (winner, refused) = match (first, second) {
            (Ok(PinStatus::NewlyPinned), Err(error)) => (1u8, error),
            (Err(error), Ok(PinStatus::NewlyPinned)) => (2u8, error),
            result => panic!("unexpected concurrent results {result:?}"),
        };
        assert!(
            matches!(refused,TrustError::BundleReplaced{bundle_id,pinned,presented,..}
            if bundle_id == id && pinned == hex::encode([winner;32]) && presented == hex::encode([3-winner;32]))
        );
        assert_eq!(pin(winner).unwrap(), PinStatus::Matches);
    }
}
