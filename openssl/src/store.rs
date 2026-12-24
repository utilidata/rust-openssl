//! Load keys, certificates, and other objects from an OpenSSL Store:
//! https://docs.openssl.org/3.0/man7/ossl_store
//!
//! Requires OpenSSL 3.0 or newer.
//!
//! # Examples
//!
//! Load the private key and the certificates from a file that holds both:
//!
//! ```no_run
//! use openssl::store::Store;
//!
//! let mut key = None;
//! let mut certs = vec![];
//! for info in Store::open("/path/to/secret.pem").unwrap() {
//!     let info = info.unwrap();
//!     if let Some(k) = info.private_key() {
//!         key = Some(k);
//!     } else if let Some(cert) = info.certificate() {
//!         certs.push(cert);
//!     }
//! }
//! ```

use std::{
    ffi::{CStr, CString},
    marker::PhantomData,
    ptr,
};

use crate::{
    cvt, cvt_p,
    error::ErrorStack,
    lib_ctx::LibCtxRef,
    pkey::{PKey, PKeyRef, Params, Private, Public},
    x509::{X509Crl, X509Ref, X509},
};
use foreign_types::{ForeignType, ForeignTypeRef};
use libc::c_int;
use openssl_macros::corresponds;

/// The type of an object loaded from a [`Store`].
///
/// These are expressed as the constants described in
/// [OSSL_STORE_INFO](https://docs.openssl.org/master/man3/OSSL_STORE_INFO/#supported-objects).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct StoreInfoType(c_int);

impl StoreInfoType {
    /// OSSL_STORE_INFO_NAME
    pub const NAME: StoreInfoType = StoreInfoType(ffi::OSSL_STORE_INFO_NAME);
    /// OSSL_STORE_INFO_PARAMS
    pub const PARAMS: StoreInfoType = StoreInfoType(ffi::OSSL_STORE_INFO_PARAMS);
    /// OSSL_STORE_INFO_PUBKEY
    pub const PUBLIC_KEY: StoreInfoType = StoreInfoType(ffi::OSSL_STORE_INFO_PUBKEY);
    /// OSSL_STORE_INFO_PKEY
    pub const PRIVATE_KEY: StoreInfoType = StoreInfoType(ffi::OSSL_STORE_INFO_PKEY);
    /// OSSL_STORE_INFO_CERT
    pub const CERTIFICATE: StoreInfoType = StoreInfoType(ffi::OSSL_STORE_INFO_CERT);
    /// OSSL_STORE_INFO_CRL
    pub const CRL: StoreInfoType = StoreInfoType(ffi::OSSL_STORE_INFO_CRL);

    /// Constructs a `StoreInfoType` from a raw OpenSSL value.
    pub const fn from_raw(value: c_int) -> StoreInfoType {
        StoreInfoType(value)
    }

    /// Returns the raw OpenSSL value represented by this type.
    pub fn as_raw(&self) -> c_int {
        self.0
    }
}

/// A store opened at a URI.
///
/// A `Store` instance iterates over the objects at its URI, with each step loading an object with
/// [`OSSL_STORE_load`]. If a load step fails, the iterator will still attempt to load the next.
///
/// [`OSSL_STORE_load`]: https://docs.openssl.org/master/man3/OSSL_STORE_open/
pub struct Store<'a> {
    ctx: *mut ffi::OSSL_STORE_CTX,
    done: bool,
    /// Ties use of the store to the lifetime of the library context.
    _lib_ctx: PhantomData<&'a LibCtxRef>,
}

impl Drop for Store<'_> {
    fn drop(&mut self) {
        unsafe {
            ffi::OSSL_STORE_close(self.ctx);
        }
    }
}

impl Store<'static> {
    /// Opens the store at `uri` in the default context.
    ///
    /// # Panics
    ///
    /// Panics if `uri` contains a NUL byte.
    #[corresponds(OSSL_STORE_open_ex)]
    pub fn open(uri: &str) -> Result<Self, ErrorStack> {
        Store::open_ex(None, uri, None)
    }
}

impl<'a> Store<'a> {
    /// Opens the store at `uri`.
    ///
    /// # Panics
    ///
    /// Panics if `uri` or `properties` contains a NUL byte.
    #[corresponds(OSSL_STORE_open_ex)]
    pub fn open_ex(
        ctx: Option<&'a LibCtxRef>,
        uri: &str,
        properties: Option<&str>,
    ) -> Result<Self, ErrorStack> {
        ffi::init();
        let uri = CString::new(uri).unwrap();
        let properties = properties.map(|s| CString::new(s).unwrap());

        unsafe {
            let ctx = cvt_p(ffi::OSSL_STORE_open_ex(
                uri.as_ptr(),
                ctx.map_or(ptr::null_mut(), ForeignTypeRef::as_ptr),
                properties.as_ref().map_or(ptr::null(), |s| s.as_ptr()),
                ptr::null(),
                ptr::null_mut(),
                ptr::null(),
                None,
                ptr::null_mut(),
            ))?;

            Ok(Self {
                ctx,
                done: false,
                _lib_ctx: PhantomData,
            })
        }
    }

    /// Restricts the objects the store returns to those of type `ty`.
    ///
    /// This must be called before the first object is loaded.
    #[corresponds(OSSL_STORE_expect)]
    pub fn expect(&mut self, expected_type: StoreInfoType) -> Result<(), ErrorStack> {
        unsafe { cvt(ffi::OSSL_STORE_expect(self.ctx, expected_type.as_raw())).map(|_| ()) }
    }
}

// Should this implemented on `Store` directly? Or should we have a `into_iter()` step?
impl Iterator for Store<'_> {
    type Item = Result<StoreInfo, ErrorStack>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }

        unsafe {
            ffi::ERR_clear_error();
            let info = ffi::OSSL_STORE_load(self.ctx);
            if !info.is_null() {
                ffi::ERR_clear_error();
                return Some(Ok(StoreInfo::from_ptr(info)));
            }

            let errors = ErrorStack::get();
            if ffi::OSSL_STORE_error(self.ctx) != 0 {
                if errors.errors().is_empty() && ffi::OSSL_STORE_eof(self.ctx) != 0 {
                    return None;
                }
                return Some(Err(errors));
            }

            self.done = true;

            None
        }
    }
}

foreign_type_and_impl_send_sync! {
    type CType = ffi::OSSL_STORE_INFO;
    fn drop = ffi::OSSL_STORE_INFO_free;

    /// An object loaded from a [`Store`].
    pub struct StoreInfo;
    /// A reference to a [`StoreInfo`].
    pub struct StoreInfoRef;
}

impl StoreInfoRef {
    /// Returns the type of the object.
    #[corresponds(OSSL_STORE_INFO_get_type)]
    pub fn type_(&self) -> StoreInfoType {
        unsafe { StoreInfoType::from_raw(ffi::OSSL_STORE_INFO_get_type(self.as_ptr())) }
    }

    /// Returns the URI of a [`StoreInfoType::NAME`] object.
    #[corresponds(OSSL_STORE_INFO_get0_NAME)]
    pub fn name(&self) -> Option<&str> {
        unsafe {
            let ptr = ffi::OSSL_STORE_INFO_get0_NAME(self.as_ptr());
            if ptr.is_null() {
                None
            } else {
                CStr::from_ptr(ptr).to_str().ok()
            }
        }
    }

    /// Returns the description of a [`StoreInfoType::NAME`] object, if one was set.
    #[corresponds(OSSL_STORE_INFO_get0_NAME_description)]
    pub fn name_description(&self) -> Option<&str> {
        unsafe {
            let ptr = ffi::OSSL_STORE_INFO_get0_NAME_description(self.as_ptr());
            if ptr.is_null() {
                None
            } else {
                CStr::from_ptr(ptr).to_str().ok()
            }
        }
    }

    /// Returns the parameters held by a [`StoreInfoType::PARAMS`] object.
    #[corresponds(OSSL_STORE_INFO_get1_PARAMS)]
    pub fn params(&self) -> Option<PKey<Params>> {
        unsafe {
            let ptr = ffi::OSSL_STORE_INFO_get0_PARAMS(self.as_ptr());
            if ptr.is_null() {
                None
            } else {
                Some(PKeyRef::<Params>::from_ptr(ptr).to_owned())
            }
        }
    }

    /// Returns the key held by a [`StoreInfoType::PUBLIC_KEY`] object.
    #[corresponds(OSSL_STORE_INFO_get1_PUBKEY)]
    pub fn public_key(&self) -> Option<PKey<Public>> {
        unsafe {
            let ptr = ffi::OSSL_STORE_INFO_get0_PUBKEY(self.as_ptr());
            if ptr.is_null() {
                None
            } else {
                Some(PKeyRef::<Public>::from_ptr(ptr).to_owned())
            }
        }
    }

    /// Returns the key held by a [`StoreInfoType::PRIVATE_KEY`] object.
    #[corresponds(OSSL_STORE_INFO_get1_PKEY)]
    pub fn private_key(&self) -> Option<PKey<Private>> {
        unsafe {
            let ptr = ffi::OSSL_STORE_INFO_get0_PKEY(self.as_ptr());
            if ptr.is_null() {
                None
            } else {
                Some(PKeyRef::<Private>::from_ptr(ptr).to_owned())
            }
        }
    }

    /// Returns the certificate held by a [`StoreInfoType::CERTIFICATE`] object.
    #[corresponds(OSSL_STORE_INFO_get1_CERT)]
    pub fn certificate(&self) -> Option<X509> {
        unsafe {
            let ptr = ffi::OSSL_STORE_INFO_get0_CERT(self.as_ptr());
            if ptr.is_null() {
                None
            } else {
                Some(X509Ref::from_ptr(ptr).to_owned())
            }
        }
    }

    /// Returns the certificate revocation list held by a [`StoreInfoType::CRL`] object.
    #[corresponds(OSSL_STORE_INFO_get1_CRL)]
    pub fn crl(&self) -> Option<X509Crl> {
        unsafe {
            let ptr = ffi::OSSL_STORE_INFO_get0_CRL(self.as_ptr());
            if ptr.is_null() {
                None
            } else {
                crate::util::check_up_ref(ffi::X509_CRL_up_ref(ptr));
                Some(X509Crl::from_ptr(ptr))
            }
        }
    }
}

#[cfg(test)]
mod test {
    use super::*;

    use crate::lib_ctx::LibCtx;
    use crate::pkey::KeyType;
    use crate::provider::Provider;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::LazyLock;

    const CERT_PEM: &[u8] = include_bytes!("../test/cert.pem");
    const KEY_PEM: &[u8] = include_bytes!("../test/key.pem");

    static TEST_DIR: LazyLock<PathBuf> =
        LazyLock::new(|| Path::new(env!("CARGO_MANIFEST_DIR")).join("test"));

    fn file_uri(path: impl AsRef<Path>) -> String {
        let path = path.as_ref().to_str().unwrap().replace('\\', "/");
        if path.starts_with('/') {
            format!("file://{}", path)
        } else {
            format!("file:///{}", path)
        }
    }

    fn load_store(uri: impl AsRef<Path>) -> Vec<StoreInfo> {
        let infos = Store::open(uri.as_ref().to_str().unwrap())
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert!(ErrorStack::get().errors().is_empty());
        infos
    }

    fn types(infos: &[StoreInfo]) -> Vec<StoreInfoType> {
        infos.iter().map(|info| info.type_()).collect()
    }

    struct TempFile(String);

    impl TempFile {
        fn new(name: &str, contents: &[u8]) -> TempFile {
            let path = std::env::temp_dir().join(format!(
                "rust-openssl-store-{}-{}",
                std::process::id(),
                name
            ));
            fs::write(&path, contents).unwrap();
            TempFile(path.to_str().unwrap().to_string())
        }
    }

    impl Drop for TempFile {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }

    #[test]
    fn certificate() {
        let infos = load_store(file_uri(TEST_DIR.join("cert.pem")));
        assert_eq!(types(&infos), [StoreInfoType::CERTIFICATE]);

        let info = &infos[0];
        assert_eq!(
            info.certificate().unwrap(),
            X509::from_pem(CERT_PEM).unwrap()
        );
        assert!(info.name().is_none());
        assert!(info.params().is_none());
        assert!(info.public_key().is_none());
        assert!(info.private_key().is_none());
        assert!(info.crl().is_none());
        assert!(ErrorStack::get().errors().is_empty());
    }

    #[test]
    fn certificates_are_returned_in_order() {
        let infos = load_store(TEST_DIR.join("certs.pem"));
        let certs: Vec<_> = infos.iter().map(|i| i.certificate().unwrap()).collect();
        assert_eq!(
            certs,
            X509::stack_from_pem(include_bytes!("../test/certs.pem")).unwrap()
        );
        assert_eq!(certs.len(), 2);
    }

    #[test]
    fn private_key_pem_and_der() {
        let expected = PKey::private_key_from_pem(KEY_PEM).unwrap();
        for file in ["key.pem", "key.der"] {
            let infos = load_store(TEST_DIR.join(file));
            assert_eq!(types(&infos), [StoreInfoType::PRIVATE_KEY]);

            let key = infos[0].private_key().unwrap();
            assert_eq!(
                key.private_key_to_der().unwrap(),
                expected.private_key_to_der().unwrap()
            );
            assert!(infos[0].public_key().is_none());
        }
    }

    #[test]
    fn public_key() {
        let infos = load_store(TEST_DIR.join("key.pem.pub"));
        assert_eq!(types(&infos), [StoreInfoType::PUBLIC_KEY]);

        let expected = PKey::public_key_from_pem(include_bytes!("../test/key.pem.pub")).unwrap();
        assert!(infos[0].public_key().unwrap().public_eq(&expected));
        assert!(infos[0].private_key().is_none());
    }

    #[test]
    fn params() {
        let infos = load_store(TEST_DIR.join("dhparams.pem"));
        assert_eq!(types(&infos), [StoreInfoType::PARAMS]);
        assert!(infos[0].params().unwrap().is_a(KeyType::DH));
    }

    #[test]
    fn crl() {
        let infos = load_store(TEST_DIR.join("test.crl"));
        assert_eq!(types(&infos), [StoreInfoType::CRL]);

        let crl = infos[0].crl().unwrap();
        let expected = X509Crl::from_der(include_bytes!("../test/test.crl")).unwrap();
        assert_eq!(crl.to_der().unwrap(), expected.to_der().unwrap());
    }

    #[test]
    fn directory_entries_are_names() {
        let infos = load_store(file_uri(&*TEST_DIR));
        assert!(infos.len() > 1);
        assert!(infos.iter().all(|i| i.type_() == StoreInfoType::NAME));

        let name = infos
            .iter()
            .filter_map(|i| i.name())
            .find(|name| name.ends_with("/cert.pem"))
            .unwrap();
        let cert = load_store(name);
        assert_eq!(
            cert[0].certificate().unwrap(),
            X509::from_pem(CERT_PEM).unwrap()
        );
    }

    #[test]
    fn expect_filters_objects() {
        let file = TempFile::new("cert-and-key.pem", &[CERT_PEM, KEY_PEM].concat());
        assert_eq!(
            types(&load_store(&file.0)),
            [StoreInfoType::CERTIFICATE, StoreInfoType::PRIVATE_KEY]
        );

        for ty in [StoreInfoType::CERTIFICATE, StoreInfoType::PRIVATE_KEY] {
            let mut store = Store::open(&file.0).unwrap();
            store.expect(ty).unwrap();
            let infos = store.filter_map(Result::ok).collect::<Vec<_>>();
            assert_eq!(types(&infos), [ty]);
        }
    }

    #[test]
    fn expect_after_loading_fails() {
        let mut store = Store::open(TEST_DIR.join("cert.pem").to_str().unwrap()).unwrap();
        store.next().unwrap().unwrap();
        assert!(store.expect(StoreInfoType::CERTIFICATE).is_err());
    }

    #[test]
    fn failed_object_does_not_end_iteration() {
        let bad = b"-----BEGIN CERTIFICATE-----\nZ2FyYmFnZQ==\n-----END CERTIFICATE-----\n";
        let file = TempFile::new("bad-object.pem", &[CERT_PEM, bad, KEY_PEM].concat());

        let mut store = Store::open(&file.0).unwrap();
        let cert = store.next().unwrap().unwrap();
        assert_eq!(cert.type_(), StoreInfoType::CERTIFICATE);
        let errors = store.next().unwrap().err().unwrap();
        assert!(!errors.errors().is_empty());
        let key = store.next().unwrap().unwrap();
        assert_eq!(key.type_(), StoreInfoType::PRIVATE_KEY);
        assert!(store.next().is_none());
        assert!(store.next().is_none());
        assert!(ErrorStack::get().errors().is_empty());
    }

    #[test]
    fn damaged_last_object_ends_with_errors() {
        let key = std::str::from_utf8(KEY_PEM).unwrap();
        let truncated = &key[..key.find("-----END").unwrap()];
        let file = TempFile::new("truncated.pem", &[CERT_PEM, truncated.as_bytes()].concat());

        let mut store = Store::open(&file.0).unwrap();
        let cert = store.next().unwrap().unwrap();
        assert_eq!(cert.type_(), StoreInfoType::CERTIFICATE);
        // The file loader reports several errors for the damaged key before it reaches the end.
        let rest = store.by_ref().take(100).collect::<Vec<_>>();
        assert!(!rest.is_empty() && rest.len() < 100);
        assert!(rest.iter().all(|r| r.is_err()));
        assert!(store.next().is_none());
        assert!(ErrorStack::get().errors().is_empty());
    }

    #[test]
    fn errors_already_queued_are_not_reported() {
        let file = TempFile::new("empty-after-error.pem", b"");
        let mut store = Store::open(&file.0).unwrap();
        X509::from_pem(b"not a certificate").unwrap_err().put();
        assert!(store.next().is_none());
    }

    #[test]
    fn object_needing_passphrase_is_an_error() {
        let mut store = Store::open(TEST_DIR.join("rsa-encrypted.pem").to_str().unwrap()).unwrap();
        let errors = store.next().unwrap().err().unwrap();
        assert!(!errors.errors().is_empty());
        assert!(store.next().is_none());
        assert!(ErrorStack::get().errors().is_empty());
    }

    #[test]
    fn data_after_the_last_object_is_ignored() {
        for trailer in [&b"\n\n"[..], b"not an object\n"] {
            let file = TempFile::new("trailer.pem", &[CERT_PEM, trailer].concat());
            assert_eq!(types(&load_store(&file.0)), [StoreInfoType::CERTIFICATE]);
        }
    }

    #[test]
    fn empty_file() {
        let file = TempFile::new("empty.pem", b"");
        assert!(load_store(&file.0).is_empty());
    }

    #[test]
    fn missing_file() {
        let path = TEST_DIR.join("no-such-file.pem");
        assert!(Store::open(path.to_str().unwrap()).is_err());
        assert!(Store::open(&file_uri(&path)).is_err());
        assert!(ErrorStack::get().errors().is_empty());
    }

    #[test]
    fn lib_ctx_and_properties() {
        let ctx = LibCtx::new().unwrap();
        let _provider = Provider::load(Some(&ctx), "default").unwrap();
        let uri = file_uri(&TEST_DIR.join("cert.pem"));

        let store = Store::open_ex(Some(&ctx), &uri, Some("provider=default")).unwrap();
        let infos = store.collect::<Result<Vec<_>, _>>().unwrap();
        assert_eq!(types(&infos), [StoreInfoType::CERTIFICATE]);

        assert!(Store::open_ex(Some(&ctx), &uri, Some("provider=no-such-provider")).is_err());
    }
}
