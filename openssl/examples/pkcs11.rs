//! An example that loads the objects at a PKCS#11 URI from a token, and signs a message with the
//! private key it finds there.
//!
//! To try it without hardware, make a token with [SoftHSM] and import a key into it:
//!
//! ```sh
//! export SOFTHSM2_CONF=/path/to/softhsm2.conf  # with `directories.tokendir = /path/to/tokens`
//! softhsm2-util --init-token --free --label my-token --pin 1234 --so-pin 5678
//! openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out key.pem
//! softhsm2-util --import key.pem --token my-token --label my-key --id 01 --pin 1234
//! ```
//!
//! Requires OpenSSL 3.0 or newer.
//!
//! [pkcs11-provider]: https://github.com/latchset/pkcs11-provider
//! [RFC 7512]: https://www.rfc-editor.org/rfc/rfc7512
//! [SoftHSM]: https://github.com/softhsm/SoftHSMv2

#[cfg(ossl300)]
fn main() {
    example::run()
}

#[cfg(not(ossl300))]
fn main() {
    eprintln!("this example requires OpenSSL 3.0 or newer");
}

#[cfg(ossl300)]
mod example {
    use openssl::{
        hash::MessageDigest,
        lib_ctx::LibCtx,
        provider::Provider,
        sign::{Signer, Verifier},
        store::{Store, StoreInfoType},
    };

    /// A loader that can't get beyond a failure may return errors indefinitely,
    /// so set a limit.
    const MAX_ERRORS: usize = 10;

    /// Content to be signed.
    const MESSAGE: &[u8] = b"Hello, World! -signed, a PKCS#11 token";

    pub(super) fn run() {
        let uri = match std::env::args().nth(1) {
            Some(uri) => uri,
            None => {
                eprintln!("Usage: pkcs11 <pkcs11-uri>");
                return;
            }
        };

        let ctx = LibCtx::new().unwrap();
        let _default =
            Provider::load(Some(&ctx), "default").expect("failed to load the default provider");
        let _pkcs11 = Provider::load(Some(&ctx), "pkcs11")
            .expect("failed to load the pkcs11-provider; check OPENSSL_MODULES");

        let mut private_key = None;
        let mut public_key = None;
        let mut errors = 0;
        for info in Store::open_ex(Some(&ctx), &uri, None).expect("failed to open store") {
            let info = match info {
                Ok(info) => info,
                Err(e) => {
                    eprintln!("Error loading an object: {:?}", e);
                    errors += 1;
                    if errors == MAX_ERRORS {
                        break;
                    }
                    continue;
                }
            };

            match info.type_() {
                StoreInfoType::PRIVATE_KEY => {
                    let key = info.private_key().unwrap();
                    println!("Private key: id={:?}, bits={}", key.id(), key.bits());
                    private_key = Some(key);
                }
                StoreInfoType::PUBLIC_KEY => {
                    let key = info.public_key().unwrap();
                    println!("Public key: id={:?}, bits={}", key.id(), key.bits());
                    public_key = Some(key);
                }
                StoreInfoType::CERTIFICATE => {
                    let cert = info.certificate().unwrap();
                    println!("Certificate: subject_name={:?}", cert.subject_name());
                    public_key = Some(cert.public_key().unwrap());
                }
                StoreInfoType::NAME => println!("Name: {}", info.name().unwrap()),
                other => println!("Other: {:?}", other),
            }
        }

        let private_key = match private_key {
            Some(key) => key,
            None => {
                panic!("Failed to load private key from {}", uri);
            }
        };

        let mut signer = Signer::new(MessageDigest::sha256(), &private_key)
            .expect("failed to instantiate signer");
        signer.update(MESSAGE).expect("failed to update signer");
        let signature = signer.sign_to_vec().expect("failed to sign to vector");
        println!("Signature length: {} bytes", signature.len());

        // Check the signature with the public key, if available;
        // check with the private key otherwise.
        let verified = match &public_key {
            Some(key) => {
                let mut verifier = Verifier::new(MessageDigest::sha256(), key).unwrap();
                verifier.update(MESSAGE).unwrap();
                verifier.verify(&signature).unwrap()
            }
            None => {
                let mut verifier = Verifier::new(MessageDigest::sha256(), &private_key).unwrap();
                verifier.update(MESSAGE).unwrap();
                verifier.verify(&signature).unwrap()
            }
        };

        println!("Verified: {}", verified);
    }
}
