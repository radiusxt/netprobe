//! Self-signed certificate generation for local development and tests.
//! For testing purposes only.

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::io;

/// A freshly generated certificate and key, in both PEM (for disk) and DER (for rustls) form.
pub struct SelfSigned {
    pub cert_pem: String,
    pub key_pem: String,
    pub cert_der: CertificateDer<'static>,
    pub key_der: PrivateKeyDer<'static>,
}

/// Generate a self-signed certificate valid for the given names.
/// Entries parsing as IP addresses become IP subject alternative names
/// while everything else becomes a DNS name.
pub fn generate_self_signed(names: &[String]) -> io::Result<SelfSigned> {
    if names.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "at least one name is required",
        ));
    }

    let certified = rcgen::generate_simple_self_signed(names.to_vec())
        .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        
    Ok(SelfSigned {
        cert_pem: certified.cert.pem(),
        key_pem: certified.key_pair.serialize_pem(),
        cert_der: certified.cert.der().clone(),
        key_der: PrivatePkcs8KeyDer::from(certified.key_pair.serialize_der()).into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_pem_and_der() {
        let c = generate_self_signed(&["localhost".into(), "127.0.0.1".into()]).unwrap();
        assert!(c.cert_pem.starts_with("-----BEGIN CERTIFICATE-----"));
        assert!(c.key_pem.contains("PRIVATE KEY"));
        assert!(!c.cert_der.is_empty());
    }

    #[test]
    fn requires_a_name() {
        assert!(generate_self_signed(&[]).is_err());
    }
}
