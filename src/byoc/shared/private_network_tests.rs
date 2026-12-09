// SPDX-FileCopyrightText: 2026 Caution SEZC
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

use super::tests::{ENV, ORG, SOURCE, environment, pending, private_fixture};
use super::*;

const PRIVATE_HCL: &str = r#"
caution {
  provider {
    type = "aws"
    region = "us-east-1"
    vpc_id = "vpc-0123456789abcdef0"
    subnet_ids = ["subnet-0123456789abcdef0", "subnet-1123456789abcdef0"]
    private_ingress {
      allowed_security_group_ids = ["sg-0123456789abcdef0"]
      verifier_security_group_ids = ["sg-1123456789abcdef0"]
    }
  }
}
enclave "app" {
  network {
    ingress {
      cidr_ipv4 = "10.0.0.0/8"
      port = 8080
    }
    http {
      port = 8080
      e2e_encryption { mode = "steve" }
    }
  }
}
"#;

fn unauthenticated_client(cache: &Path) -> ApiClient {
    ApiClient {
        base_url: "http://127.0.0.1:1".into(),
        config_path: cache.join("missing-session.json"),
        client: reqwest::Client::new(),
        deployment_path: Some(cache.join("deployment.json")),
        verbose: false,
        qr: false,
        access_token: None,
        workdir: Some(cache.to_path_buf()),
    }
}

#[test]
fn private_discovery_preserves_public_init_and_detects_valid_private_configuration() {
    for source_hcl in [None, Some("not valid HCL {"), Some("")] {
        let checkout = tempfile::tempdir().unwrap();
        if let Some(hcl) = source_hcl {
            fs::write(checkout.path().join("caution.hcl"), hcl).unwrap();
        }
        assert_eq!(
            private_network::requested(checkout.path(), &ByocInitOptions::default()).unwrap(),
            (None, None),
            "public discovery must tolerate missing or invalid configuration: {source_hcl:?}"
        );
    }
    let checkout = tempfile::tempdir().unwrap();
    let mut public: caution_config::ConfigurationFile = hcl::from_str(PRIVATE_HCL).unwrap();
    let caution_config::Provider::Aws(aws) =
        public.caution.as_mut().unwrap().provider.as_mut().unwrap();
    aws.private_ingress = None;
    fs::write(
        checkout.path().join("caution.hcl"),
        hcl::to_string(&public).unwrap(),
    )
    .unwrap();
    assert_eq!(
        private_network::requested(checkout.path(), &ByocInitOptions::default()).unwrap(),
        (None, None)
    );
    fs::write(checkout.path().join("caution.hcl"), PRIVATE_HCL).unwrap();
    assert_eq!(
        private_network::requested(checkout.path(), &ByocInitOptions::default()).unwrap(),
        (Some(private_fixture()), Some("us-east-1".into()))
    );
}

#[test]
fn private_checkout_cannot_be_downgraded_by_cache_override() {
    let checkout = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    fs::write(checkout.path().join("caution.hcl"), PRIVATE_HCL).unwrap();
    let client = unauthenticated_client(cache.path());
    let options = ByocInitOptions {
        local: true,
        ..Default::default()
    };
    let conflicting = PRIVATE_HCL.replace("vpc-0123456789abcdef0", "vpc-1123456789abcdef0");
    for cached_hcl in [
        None,
        Some(""),
        Some("not valid HCL {"),
        Some(conflicting.as_str()),
    ] {
        if let Some(hcl) = cached_hcl {
            fs::write(cache.path().join("caution.hcl"), hcl).unwrap();
        }
        assert!(
            uses_v2(&client, checkout.path(), None, &options).unwrap(),
            "private checkout must select v2 regardless of cached HCL: {cached_hcl:?}"
        );
        assert_eq!(
            private_network::requested(checkout.path(), &options).unwrap(),
            (Some(private_fixture()), Some("us-east-1".into()))
        );
    }
}

#[test]
fn private_checkout_exact_flag_match_cannot_be_bypassed_by_cache_override() {
    let checkout = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    fs::write(checkout.path().join("caution.hcl"), PRIVATE_HCL).unwrap();
    let client = unauthenticated_client(cache.path());
    let mut changed_vpc = private_fixture();
    changed_vpc.vpc_id = "vpc-1123456789abcdef0".into();
    let mut reversed_subnets = private_fixture();
    reversed_subnets.subnet_ids.reverse();
    for changed in [changed_vpc, reversed_subnets] {
        let options = ByocInitOptions {
            private_network: true,
            local: true,
            vpc: super::super::VpcSelection {
                vpc_id: Some(changed.vpc_id),
                subnet_ids: Some(changed.subnet_ids),
            },
            ..Default::default()
        };
        assert!(matches!(
            uses_v2(&client, checkout.path(), None, &options),
            Err(SharedInitError::Refused {
                message: "Private network flags must exactly match caution.hcl placement",
                ..
            })
        ));
    }
}

#[test]
fn private_cache_hcl_does_not_change_public_checkout_defaults() {
    let checkout = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    fs::write(cache.path().join("caution.hcl"), PRIVATE_HCL).unwrap();
    let client = unauthenticated_client(cache.path());
    for source_hcl in [None, Some(""), Some("not valid HCL {")] {
        if let Some(hcl) = source_hcl {
            fs::write(checkout.path().join("caution.hcl"), hcl).unwrap();
        }
        let defaults = ByocInitOptions::default();
        assert_eq!(
            private_network::requested(checkout.path(), &defaults).unwrap(),
            (None, None)
        );
        assert!(uses_v2(&client, checkout.path(), None, &defaults).unwrap());
        let legacy = ByocInitOptions {
            local: true,
            ..Default::default()
        };
        assert!(!uses_v2(&client, checkout.path(), None, &legacy).unwrap());
    }
}

#[test]
fn private_flags_require_private_hcl_before_authentication_or_import() {
    let checkout = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    let client = unauthenticated_client(cache.path());
    let mut public: caution_config::ConfigurationFile = hcl::from_str(PRIVATE_HCL).unwrap();
    let caution_config::Provider::Aws(aws) =
        public.caution.as_mut().unwrap().provider.as_mut().unwrap();
    aws.private_ingress = None;
    let public = hcl::to_string(&public).unwrap();
    let options = ByocInitOptions {
        private_network: true,
        local: true,
        vpc: super::super::VpcSelection {
            vpc_id: Some(private_fixture().vpc_id),
            subnet_ids: Some(private_fixture().subnet_ids),
        },
        ..Default::default()
    };
    fs::write(cache.path().join("caution.hcl"), PRIVATE_HCL).unwrap();
    let missing_handoff = checkout.path().join("missing-handoff.json");
    for source_hcl in [None, Some(""), Some(public.as_str())] {
        if let Some(hcl) = source_hcl {
            fs::write(checkout.path().join("caution.hcl"), hcl).unwrap();
        }
        for config_path in [None, Some(missing_handoff.as_path())] {
            let result = uses_v2(&client, checkout.path(), config_path, &options);
            assert!(
                matches!(result, Err(SharedInitError::Refused { message, .. })
                    if message.contains("caution.hcl") && message.contains("private_ingress") && message.contains("STEVE")),
                "private flags cannot substitute for complete checkout HCL: {result:?}"
            );
        }
        assert!(!cache.path().join(JOURNAL_NAME).exists());
        assert!(!cache.path().join("deployment.json").exists());
        assert_eq!(
            fs::read_to_string(checkout.path().join("caution.hcl"))
                .ok()
                .as_deref(),
            source_hcl,
            "preflight must not create or rewrite a public scaffold"
        );
    }
}

#[test]
fn private_preflight_validates_steve_and_placement_before_authentication() {
    let checkout = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    let client = unauthenticated_client(cache.path());
    let missing_handoff = checkout.path().join("missing-handoff.json");
    for invalid in [
        "not valid HCL {".to_string(),
        PRIVATE_HCL.replace("e2e_encryption { mode = \"steve\" }", ""),
        PRIVATE_HCL.replace("mode = \"steve\"", "enabled = false"),
        PRIVATE_HCL.replace(
            "mode = \"steve\"",
            "mode = \"steve\"\nallow_plaintext_fallback = true",
        ),
        PRIVATE_HCL.replace("vpc_id = \"vpc-0123456789abcdef0\"", ""),
        PRIVATE_HCL.replace("vpc-0123456789abcdef0", "vpc-invalid"),
        PRIVATE_HCL.replace(
            "subnet_ids = [\"subnet-0123456789abcdef0\", \"subnet-1123456789abcdef0\"]",
            "subnet_ids = []",
        ),
        PRIVATE_HCL.replace("sg-0123456789abcdef0", "sg-invalid"),
    ] {
        fs::write(checkout.path().join("caution.hcl"), &invalid).unwrap();
        assert_eq!(
            private_network::requested(checkout.path(), &ByocInitOptions::default()).unwrap(),
            (None, None),
            "implicit discovery must not reject a public init because configuration is invalid"
        );
        let options = ByocInitOptions {
            private_network: true,
            local: true,
            ..Default::default()
        };
        let result = uses_v2(&client, checkout.path(), Some(&missing_handoff), &options);
        assert!(
            matches!(
                result,
                Err(SharedInitError::Operation {
                    operation: "parse private placement configuration",
                    ..
                })
            ),
            "explicit private request must reject invalid HCL before authentication/import: {result:?}"
        );
    }
    fs::write(checkout.path().join("caution.hcl"), PRIVATE_HCL).unwrap();
    let matching_flags = ByocInitOptions {
        private_network: true,
        local: true,
        vpc: super::super::VpcSelection {
            vpc_id: Some(private_fixture().vpc_id),
            subnet_ids: Some(private_fixture().subnet_ids),
        },
        ..Default::default()
    };
    assert!(uses_v2(&client, checkout.path(), None, &matching_flags).unwrap());
    assert_eq!(
        private_network::requested(checkout.path(), &matching_flags).unwrap(),
        (Some(private_fixture()), Some("us-east-1".into()))
    );
}

#[test]
fn conflicting_private_bootstrap_never_invokes_container_and_retains_journal_identity() {
    let directory = tempfile::tempdir().unwrap();
    let journal = directory.path().join(JOURNAL_NAME);
    let mut pending = pending();
    pending.bootstrap = true;
    pending.local = true;
    pending.request.environment_id = Uuid::new_v4();
    pending.request.share_with = None;
    pending.request.private_network = Some(private_fixture());
    persist_pending(&journal, &pending).unwrap();
    let before = fs::read(&journal).unwrap();
    let mut different_placement = private_fixture();
    different_placement.subnet_ids.reverse();
    for private in [None, Some(different_placement)] {
        for state in ["active", "retiring"] {
            let mut existing = environment(ENV);
            existing.private_network = private.clone();
            existing.state = state.into();
            let error = private_network::bootstrap_if_available::<()>(
                &[existing],
                &pending,
                || Ok("123456789012".into()),
                || panic!("conflicting account/region must not invoke bootstrap"),
            )
            .unwrap_err();
            assert!(error.to_string().contains("retire"));
            assert_eq!(fs::read(&journal).unwrap(), before);
            assert_eq!(
                load_pending(&journal).unwrap().unwrap().request,
                pending.request
            );
            assert_ne!(pending.request.environment_id, ENV);
        }
    }
}

#[test]
fn private_bootstrap_checks_verified_account_and_allows_only_nonconflicting_slots() {
    let mut pending = pending();
    pending.request.private_network = Some(private_fixture());
    pending.request.environment_id = SOURCE;
    let mut other_region = environment(ENV);
    other_region.region = "us-west-2".into();
    let mut other_org = environment(ENV);
    other_org.organization_id = Uuid::new_v4();
    let mut retired = environment(ENV);
    retired.state = "revoked".into();
    for (existing, verified_account) in [
        (environment(ENV), "999999999999"),
        (other_region, "123456789012"),
        (other_org, "123456789012"),
        (retired, "123456789012"),
    ] {
        let calls = std::cell::Cell::new(0);
        private_network::bootstrap_if_available(
            &[existing],
            &pending,
            || Ok(verified_account.into()),
            || {
                calls.set(calls.get() + 1);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(calls.get(), 1);
    }
    for account in ["", "12345678901x", "１２３４５６７８９０１２"] {
        assert!(
            private_network::bootstrap_if_available::<()>(
                &[],
                &pending,
                || Ok(account.into()),
                || panic!("invalid identity must not invoke bootstrap"),
            )
            .is_err()
        );
    }
    assert!(
        private_network::bootstrap_if_available::<()>(
            &[],
            &pending,
            || Err(refused("identity lookup failed")),
            || panic!("unverified identity must not invoke bootstrap"),
        )
        .is_err()
    );
}

#[test]
fn public_bootstrap_does_not_gain_a_local_sts_requirement() {
    let pending = pending();
    let original = serde_json::to_value(&pending).unwrap();
    assert!(original.get("local").is_none());
    assert!(original["request"].get("private_network").is_none());
    private_network::bootstrap_if_available(
        &[environment(ENV)],
        &pending,
        || panic!("legacy/public bootstrap must not require STS"),
        || Ok(()),
    )
    .unwrap();
    assert_eq!(serde_json::to_value(&pending).unwrap(), original);
    assert!(
        private_network::select(
            &[environment(ENV)],
            ORG,
            Some(ENV),
            None,
            Some(&private_fixture())
        )
        .is_err()
    );
}

#[test]
fn private_selection_preserves_fresh_uuid_without_upgrading_registered_identity() {
    assert!(
        private_network::select(
            &[environment(ENV)],
            ORG,
            Some(SOURCE),
            Some("us-east-1"),
            Some(&private_fixture())
        )
        .unwrap()
        .is_none()
    );
    assert!(private_network::select(&[environment(ENV)], ORG, Some(SOURCE), None, None).is_err());
    assert!(
        private_network::select(&[], ORG, Some(Uuid::nil()), None, Some(&private_fixture()))
            .is_err()
    );
    let mut registered = environment(ENV);
    registered.private_network = Some(private_fixture());
    assert_eq!(
        private_network::select(
            &[registered.clone()],
            ORG,
            Some(ENV),
            None,
            Some(&private_fixture())
        )
        .unwrap()
        .unwrap()
        .id,
        ENV
    );
    registered.state = "revoked".into();
    assert!(
        private_network::select(
            &[registered],
            ORG,
            Some(ENV),
            None,
            Some(&private_fixture())
        )
        .is_err()
    );
}

#[test]
fn private_identity_command_uses_the_exact_bootstrap_keys_without_exposing_them_in_args() {
    for token in [None, Some("session-secret")] {
        let command =
            private_network::identity_command("access-secret", "key-secret", token, "us-east-1");
        let args: Vec<_> = command
            .get_args()
            .map(|arg| arg.to_str().unwrap())
            .collect();
        assert_eq!(
            args,
            [
                "sts",
                "get-caller-identity",
                "--region",
                "us-east-1",
                "--output",
                "json"
            ]
        );
        let envs: std::collections::BTreeMap<_, _> = command
            .get_envs()
            .map(|(key, value)| {
                (
                    key.to_str().unwrap(),
                    value.map(|value| value.to_str().unwrap()),
                )
            })
            .collect();
        assert_eq!(envs["AWS_ACCESS_KEY_ID"], Some("access-secret"));
        assert_eq!(envs["AWS_SECRET_ACCESS_KEY"], Some("key-secret"));
        assert_eq!(envs["AWS_SESSION_TOKEN"], token);
        assert_eq!(envs["AWS_PROFILE"], None);
        assert_eq!(envs["AWS_DEFAULT_PROFILE"], None);
        assert_eq!(envs["AWS_SECURITY_TOKEN"], None);
    }
}
