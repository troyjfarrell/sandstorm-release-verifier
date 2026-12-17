//! Verify Sandstorm release signatures
//!
//! Place this program in your ``$SANDSTORM_ROOT/bin/gpg`` if your copy of GNU Privacy Guard is not
//! working due to shared library problems.

fn main() {
    use pgp::composed::Deserializable;

    let args: Vec<String> = std::env::args().skip(1).collect();
    // Ensure that this is called like gpg.
    if
        args.len() != 10 ||
        args[0].as_str() != "--no-options" ||
        args[1].as_str() != "--no-tty" ||
        !args[2].starts_with("--homedir=/tmp/sandstorm-update-gpg.") ||
        args[3].as_str() != "--no-default-keyring" ||
        !args[4].starts_with("--keyring=") ||
        args[5].as_str() != "--no-auto-key-retrieve" ||
        !args[6].starts_with("--status-fd=") ||
        args[7].as_str() != "--verify"
    {
        eprintln!("This is a Sandstorm release signature verifier.");
        std::process::exit(1);
    }

    let key_path = args[4].strip_prefix("--keyring=").expect("Failed to extract signing key path from arguments");
    let status_fd = args[6].strip_prefix("--status-fd=").expect("Failed to extract status file descriptor from arguments");
    let status_fd_int: u8 = status_fd.parse().expect("Failed to extract a numeric file descriptor from --status-fd argument");
    let status = std::fs::File::create(format!("/proc/self/fd/{status_fd_int}").as_str()).expect("Failed to open status file descriptor");

    let detached_signature = pgp::composed::DetachedSignature::from_file(args[8].as_str()).expect("Failed to load signature");
    let signature = detached_signature.signature;
    let signed_archive = std::fs::File::open(args[9].as_str()).expect("Failed to open signed archive");

    let signing_keys = pgp::composed::SignedPublicKey::from_file_many(key_path).expect("Failed to load signing keys");
    for key in signing_keys.flatten() {
        if key.verify_bindings().is_err() {
            // Skipping key due to invalid bindings.
            continue;
        }
        if verify_signature(&signature, &key, &signed_archive, &status).is_ok() {
            println!("Verified.");
            std::process::exit(0);
        }
        for subkey in key.public_subkeys {
            if verify_signature(&signature, &subkey.key, &signed_archive, &status).is_ok() {
                println!("Verified.");
                std::process::exit(0);
            }
        }
    }
    std::process::exit(3);
}

fn verify_signature<K: pgp::types::VerifyingKey + pgp::types::KeyDetails>(signature: &pgp::packet::Signature, verifying_key: &K, blob: impl std::io::Read, mut status: impl std::io::Write) -> Result<(), VerifySignatureError> {
    let key_fingerprint = verifying_key.fingerprint();
    let mut fingerprint_matches = signature
        .issuer_fingerprint()
        .into_iter()
        .filter_map(|fp| if *fp == key_fingerprint { Some(key_fingerprint.clone()) } else { None });
    let fingerprint = match fingerprint_matches.next() {
        Some(fp) => fp,
        None => {
            return Err(VerifySignatureError::NoMatchingFingerprints);
        }
    };

    let timestamp: u32 = match signature.created() {
        Some(duration) => duration.as_secs(),
        None => return Err(VerifySignatureError::MissingTimestamp),
    };
    let signature_expiration = match signature.signature_expiration_time() {
        None => 0u32,
        Some(pgp::types::ExpirationDuration::NoExpiration) => 0u32,
        Some(pgp::types::ExpirationDuration::Expiring{duration}) => duration.into(),
    };
    let signature_version: u8 = signature.version().into();
    let (public_key_algo, hash_algo): (u8, u8) = match signature.config() {
        Some(config) => (config.pub_alg.into(), config.hash_alg.into()),
        None => return Err(VerifySignatureError::MissingAlgorithms),
    };

    status.write_all(b"[GNUPG:] NEWSIG\n").map_err(VerifySignatureError::StatusWriteFailed)?;
    match signature.verify(verifying_key, blob) {
        Ok(()) => {
            let message = format!("[GNUPG:] GOODSIG {fingerprint:02X}\n");
            status.write_all(message.as_bytes()).map_err(VerifySignatureError::StatusWriteFailed)?;
            let message = format!("[GNUPG:] VALIDSIG {fingerprint:02X} DATE {timestamp} {signature_expiration} {signature_version} 0 {public_key_algo} {hash_algo} 00 {fingerprint:02X}\n");
            status.write_all(message.as_bytes()).map_err(VerifySignatureError::StatusWriteFailed)?;
            status.write_all(b"[GNUPG:] TRUST_UNDEFINED 0 pgp\n").map_err(VerifySignatureError::StatusWriteFailed)?;
            Ok(())
        }
        Err(err) => {
            Err(VerifySignatureError::VerifyFailed(err))
        }
    }
}

#[derive(Debug, thiserror::Error)]
enum VerifySignatureError {
    #[error("Could not get hash and public key algorithms from signature")]
    MissingAlgorithms,

    #[error("Could not get timestamp from signature")]
    MissingTimestamp,
    
    #[error("Failed to write status message: {0}")]
    StatusWriteFailed(std::io::Error),

    #[error("No matching fingerprints")]
    NoMatchingFingerprints,

    #[error("Failed to verify signature: {0}")]
    VerifyFailed(pgp::errors::Error),
}
