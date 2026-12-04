use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose,
};

pub struct Certs {
    pub ca: PathBuf,
    pub relay_cert: PathBuf,
    pub relay_key: PathBuf,
    pub client_cert: PathBuf,
    pub client_key: PathBuf,
}

/// Create a private CA plus a relay (server) and client certificate.
///
/// This is a bootstrap helper, not a PKI: rotate by re-running it and copying
/// the three files to the machines that need them.
pub fn generate(dir: &Path, sans: &[String]) -> Result<Certs> {
    fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;

    let sans = if sans.is_empty() {
        vec!["localhost".to_string(), "127.0.0.1".to_string()]
    } else {
        sans.to_vec()
    };

    let ca_key = KeyPair::generate()?;
    let mut ca_params = CertificateParams::new(Vec::<String>::new())?;
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "rtunnel-ca");
    ca_params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    let ca_cert = ca_params.self_signed(&ca_key)?;

    let relay_key = KeyPair::generate()?;
    let mut relay_params = CertificateParams::new(sans)?;
    relay_params
        .distinguished_name
        .push(DnType::CommonName, "rtunnel-relay");
    relay_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    relay_params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyEncipherment,
    ];
    let relay_cert = relay_params.signed_by(&relay_key, &ca_cert, &ca_key)?;

    let client_key = KeyPair::generate()?;
    let mut client_params = CertificateParams::new(Vec::<String>::new())?;
    client_params
        .distinguished_name
        .push(DnType::CommonName, "rtunnel-client");
    client_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    client_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    let client_cert = client_params.signed_by(&client_key, &ca_cert, &ca_key)?;

    let out = Certs {
        ca: dir.join("ca.crt"),
        relay_cert: dir.join("relay.crt"),
        relay_key: dir.join("relay.key"),
        client_cert: dir.join("client.crt"),
        client_key: dir.join("client.key"),
    };

    fs::write(&out.ca, ca_cert.pem())?;
    fs::write(dir.join("ca.key"), ca_key.serialize_pem())?;
    fs::write(&out.relay_cert, relay_cert.pem())?;
    fs::write(&out.relay_key, relay_key.serialize_pem())?;
    fs::write(&out.client_cert, client_cert.pem())?;
    fs::write(&out.client_key, client_key.serialize_pem())?;

    Ok(out)
}
