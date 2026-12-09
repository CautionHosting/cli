// SPDX-FileCopyrightText: 2026 Caution SEZC
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

use caution_config::{ConfigurationFile, Provider};

const PRIVATE: &str = r#"
caution {
  provider {
    type = "aws"
    region = "us-east-1"
    vpc_id = "vpc-0123456789abcdef0"
    subnet_ids = ["subnet-0123456789abcdef0"]
    private_ingress {
      allowed_security_group_ids = ["sg-0123456789abcdef0"]
      verifier_security_group_ids = ["sg-abcdef01234567890"]
    }
  }
}
enclave "app" {
  network {
    ingress {
      cidr_ipv4 = "10.0.0.0/8"
      port = 8080
    }
    egress {
      cidr_ipv4 = "0.0.0.0/0"
      port = 443
    }
    http {
      port = 8080
      e2e_encryption { mode = "steve" }
    }
  }
}
"#;

#[test]
fn private_steve_round_trips_and_preserves_egress() {
    let config = ConfigurationFile::from_str(PRIVATE).unwrap();
    let Provider::Aws(aws) = config.caution.as_ref().unwrap().provider.as_ref().unwrap();
    let private = aws.private_ingress.clone().unwrap();
    assert_eq!(private.allowed_security_group_ids, ["sg-0123456789abcdef0"]);
    assert_eq!(
        private.verifier_security_group_ids,
        ["sg-abcdef01234567890"]
    );
    let network = config.enclave.as_ref().unwrap()["app"]
        .network
        .as_ref()
        .unwrap();
    assert!(network.egress_enabled());
    let round_trip = ConfigurationFile::from_str(&hcl::to_string(&config).unwrap()).unwrap();
    let Provider::Aws(aws) = round_trip.caution.unwrap().provider.unwrap();
    assert_eq!(aws.private_ingress, Some(private));
}

#[test]
fn private_rejects_tls_even_with_valid_public_tls_configuration() {
    for domain in ["orders.caution.internal", "app.example.com"] {
        let source = PRIVATE
            .replace("mode = \"steve\"", "mode = \"tls\"")
            .replace("http {", &format!("http {{\ndomain = \"{domain}\""))
            .replace("10.0.0.0/8", "0.0.0.0/0");
        let mut public: ConfigurationFile = hcl::from_str(&source).unwrap();
        let Provider::Aws(aws) = public.caution.as_mut().unwrap().provider.as_mut().unwrap();
        aws.private_ingress = None;
        assert!(ConfigurationFile::from_str(&hcl::to_string(&public).unwrap()).is_ok());
        assert!(
            matches!(
                ConfigurationFile::from_str(&source),
                Err(caution_config::FromStrError::InvalidPrivateIngress { .. })
            ),
            "private ingress must reject otherwise valid TLS for {domain}"
        );
    }
}

#[test]
fn private_requires_explicit_existing_placement() {
    for (old, new) in [
        ("vpc_id = \"vpc-0123456789abcdef0\"", ""),
        ("vpc_id = \"vpc-0123456789abcdef0\"", "vpc_id = \"vpc-XYZ\""),
        ("subnet_ids = [\"subnet-0123456789abcdef0\"]", ""),
        (
            "subnet_ids = [\"subnet-0123456789abcdef0\"]",
            "subnet_ids = []",
        ),
        ("subnet-0123456789abcdef0", "subnet-XYZ"),
        (
            "region = \"us-east-1\"",
            "region = \"us-east-1\"\nsecurity_group_id = \"sg-12345678\"",
        ),
    ] {
        assert!(
            ConfigurationFile::from_str(&PRIVATE.replace(old, new)).is_err(),
            "{new:?}"
        );
    }
}

#[test]
fn private_accepts_both_aws_id_lengths_and_the_sg_list_limit() {
    let ids = (0..caution_config::MAX_PRIVATE_INGRESS_SECURITY_GROUPS)
        .map(|i| format!("\"sg-{i:08x}\""))
        .collect::<Vec<_>>()
        .join(",");
    let config = PRIVATE
        .replace("vpc-0123456789abcdef0", "vpc-12345678")
        .replace("subnet-0123456789abcdef0", "subnet-12345678")
        .replace("[\"sg-0123456789abcdef0\"]", &format!("[{ids}]"))
        .replace("[\"sg-abcdef01234567890\"]", &format!("[{ids}]"));
    assert!(ConfigurationFile::from_str(&config).is_ok());
}

#[test]
fn public_tls_is_not_affected_by_private_mode_restrictions() {
    let mut config: ConfigurationFile = hcl::from_str(PRIVATE).unwrap();
    let Provider::Aws(aws) = config.caution.as_mut().unwrap().provider.as_mut().unwrap();
    aws.private_ingress = None;
    let network = config
        .enclave
        .as_mut()
        .unwrap()
        .get_mut("app")
        .unwrap()
        .network
        .as_mut()
        .unwrap();
    network.ingress[0].cidr_ipv4 = "0.0.0.0/0".to_string();
    let http = network.http.as_mut().unwrap();
    http.domain = Some("app.example.com".to_string());
    http.e2e_encryption.as_mut().unwrap().mode = Some(caution_config::E2eMode::Tls);
    assert!(ConfigurationFile::from_str(&hcl::to_string(&config).unwrap()).is_ok());
}

#[test]
fn private_sg_lists_are_required_bounded_unique_and_strict() {
    for (field, id) in [
        ("allowed_security_group_ids", "sg-0123456789abcdef0"),
        ("verifier_security_group_ids", "sg-abcdef01234567890"),
    ] {
        let original = format!("{field} = [\"{id}\"]");
        let too_many = (0..11)
            .map(|i| format!("\"sg-{i:08x}\""))
            .collect::<Vec<_>>()
            .join(",");
        for replacement in [
            String::new(),
            format!("{field} = []"),
            format!("{field} = null"),
            format!("{field} = [\"{id}\", \"{id}\"]"),
            format!("{field} = [\"sg-XYZ\"]"),
            format!("{field} = [\"sg-01234567\\\";bad\"]"),
            format!("{field} = [{too_many}]"),
        ] {
            assert!(
                ConfigurationFile::from_str(&PRIVATE.replace(&original, &replacement)).is_err(),
                "{replacement:?}"
            );
        }
    }
    assert!(
        ConfigurationFile::from_str(&PRIVATE.replace(
            "private_ingress {",
            "private_ingress {\nallow_public = true"
        ))
        .is_err()
    );
}

#[test]
fn private_rejects_tls_plaintext_domains_and_raw_ports() {
    for (old, new) in [
        ("mode = \"steve\"", "mode = \"tls\""),
        ("e2e_encryption { mode = \"steve\" }", ""),
        ("mode = \"steve\"", "enabled = false"),
        ("mode = \"steve\"", ""),
        ("mode = \"steve\"", "enabled = true\nmode = \"tls\""),
        (
            "mode = \"steve\"",
            "mode = \"steve\"\nallow_plaintext_fallback = true",
        ),
        ("http {", "http {\ndomain = \"app.example.com\""),
        (
            "egress {",
            "ingress {\ncidr_ipv4 = \"10.0.0.0/8\"\nport = 9000\n}\negress {",
        ),
        (
            "port = 8080\n    }",
            "start_port = 8080\nend_port = 8081\n    }",
        ),
    ] {
        assert!(
            ConfigurationFile::from_str(&PRIVATE.replace(old, new)).is_err(),
            "{new:?}"
        );
    }
    let mut parsed: ConfigurationFile = hcl::from_str(PRIVATE).unwrap();
    parsed.enclave = None;
    assert!(ConfigurationFile::from_str(&hcl::to_string(&parsed).unwrap()).is_err());
    let mut parsed: ConfigurationFile = hcl::from_str(PRIVATE).unwrap();
    parsed
        .enclave
        .as_mut()
        .unwrap()
        .get_mut("app")
        .unwrap()
        .network
        .as_mut()
        .unwrap()
        .http = None;
    assert!(ConfigurationFile::from_str(&hcl::to_string(&parsed).unwrap()).is_err());
}

#[test]
fn public_config_serialization_and_validation_remain_unchanged() {
    let mut config: ConfigurationFile = hcl::from_str(PRIVATE).unwrap();
    let Provider::Aws(aws) = config.caution.as_mut().unwrap().provider.as_mut().unwrap();
    aws.private_ingress = None;
    aws.vpc_id = None;
    aws.subnet_ids = Some(vec![]);
    aws.security_group_id = Some("sg-12345678".to_string());
    let serialized = hcl::to_string(&config).unwrap();
    assert!(!serialized.contains("private_ingress"));
    assert!(ConfigurationFile::from_str(&serialized).is_ok());
    let network = config
        .enclave
        .as_mut()
        .unwrap()
        .get_mut("app")
        .unwrap()
        .network
        .as_mut()
        .unwrap();
    network.http.as_mut().unwrap().e2e_encryption = None;
    assert!(ConfigurationFile::from_str(&hcl::to_string(&config).unwrap()).is_ok());
}
