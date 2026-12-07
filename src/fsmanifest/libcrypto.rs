// SPDX-License-Identifier: LGPL-2.1-or-later
//! libcrypto of OpenSSL 3, which makes pkcs7 signatures.
//!
//! fsmanifest doesn't link it. It loads it with dlopen() the first time a
//! command needs it, so fsmanifest runs without it, and only signing with
//! pkcs7 fails there. This is the one module of fsmanifest
//! with unsafe code. The functions of libcrypto it calls are declared
//! below as the headers of OpenSSL 3 declare them, and the types below
//! call them and free what they return. No pointer of libcrypto leaves
//! the module.

#![allow(unsafe_code)]

use std::ffi::{c_char, c_int, c_uint, c_ulong, c_void, CStr};
use std::io;
use std::marker::PhantomData;
use std::ptr::{self, NonNull};
use std::sync::OnceLock;

/// The name libcrypto of OpenSSL 3 is loaded by.
pub(crate) const SONAME: &str = "libcrypto.so.3";

/// The types of libcrypto, which fsmanifest only has pointers to.
mod sys {
    use std::ffi::{c_char, c_int, c_void};
    use std::marker::{PhantomData, PhantomPinned};

    macro_rules! opaque {
        ($($name:ident),*) => {
            $(
                #[repr(C)]
                pub(super) struct $name {
                    _private: [u8; 0],
                    _pinned: PhantomData<(*mut u8, PhantomPinned)>,
                }
            )*
        };
    }

    opaque!(Bio, CmsContentInfo, CmsSignerInfo, EvpMd, EvpPkey, Stack, X509);

    /// What OpenSSL calls for the passphrase of a key, a pem_password_cb.
    pub(super) type PasswordCallback = Option<unsafe extern "C" fn(*mut c_char, c_int, c_int, *mut c_void) -> c_int>;
}

/// Declares the functions of libcrypto that fsmanifest calls, and finds
/// them in the library.
macro_rules! functions {
    ($($name:ident($($arg:ty),*) $(-> $ret:ty)?;)*) => {
        /// The functions of libcrypto that fsmanifest calls.
        #[allow(non_snake_case)]
        struct Functions {
            $($name: unsafe extern "C" fn($($arg),*) $(-> $ret)?,)*
        }

        impl Functions {
            /// The functions of `library`, which dlopen() loaded and which
            /// is never closed. Fails where one of them is missing.
            fn find(library: NonNull<c_void>) -> Result<Functions, String> {
                Ok(Functions {
                    $($name: {
                        let symbol = symbol(library, concat!(stringify!($name), "\0"))?;
                        // SAFETY: The symbol of this name in libcrypto of
                        // OpenSSL 3 is the function that its headers
                        // declare with this prototype. A pointer to a
                        // function has the size and the representation of
                        // a pointer to an object, which dlsym() needs of
                        // the platform.
                        unsafe {
                            std::mem::transmute::<*mut c_void, unsafe extern "C" fn($($arg),*) $(-> $ret)?>(
                                symbol.as_ptr(),
                            )
                        }
                    },)*
                })
            }
        }
    };
}

functions! {
    OpenSSL_version_num() -> c_ulong;
    ERR_get_error() -> c_ulong;
    ERR_peek_last_error() -> c_ulong;
    ERR_clear_error();
    ERR_error_string_n(c_ulong, *mut c_char, usize);
    BIO_new_mem_buf(*const c_void, c_int) -> *mut sys::Bio;
    BIO_write(*mut sys::Bio, *const c_void, c_int) -> c_int;
    BIO_free_all(*mut sys::Bio);
    EVP_sha256() -> *const sys::EvpMd;
    EVP_sha512() -> *const sys::EvpMd;
    EVP_PKEY_get_base_id(*const sys::EvpPkey) -> c_int;
    EVP_PKEY_get0_type_name(*const sys::EvpPkey) -> *const c_char;
    EVP_PKEY_get_security_bits(*const sys::EvpPkey) -> c_int;
    EVP_PKEY_free(*mut sys::EvpPkey);
    PEM_read_bio_PrivateKey(*mut sys::Bio, *mut *mut sys::EvpPkey, sys::PasswordCallback, *mut c_void) -> *mut sys::EvpPkey;
    PEM_read_bio_X509(*mut sys::Bio, *mut *mut sys::X509, sys::PasswordCallback, *mut c_void) -> *mut sys::X509;
    X509_get_extension_flags(*mut sys::X509) -> u32;
    X509_get_key_usage(*mut sys::X509) -> u32;
    X509_get_extended_key_usage(*mut sys::X509) -> u32;
    X509_get0_pubkey(*const sys::X509) -> *mut sys::EvpPkey;
    X509_digest(*const sys::X509, *const sys::EvpMd, *mut u8, *mut c_uint) -> c_int;
    X509_free(*mut sys::X509);
    CMS_sign(*mut sys::X509, *mut sys::EvpPkey, *mut sys::Stack, *mut sys::Bio, c_uint) -> *mut sys::CmsContentInfo;
    CMS_add1_signer(*mut sys::CmsContentInfo, *mut sys::X509, *mut sys::EvpPkey, *const sys::EvpMd, c_uint) -> *mut sys::CmsSignerInfo;
    CMS_dataInit(*mut sys::CmsContentInfo, *mut sys::Bio) -> *mut sys::Bio;
    CMS_dataFinal(*mut sys::CmsContentInfo, *mut sys::Bio) -> c_int;
    i2d_CMS_ContentInfo(*const sys::CmsContentInfo, *mut *mut u8) -> c_int;
    CMS_ContentInfo_free(*mut sys::CmsContentInfo);
}

// The values of the headers of OpenSSL 3 that fsmanifest passes and
// compares.
const NID_RSA_ENCRYPTION: c_int = 6;
const NID_X9_62_ID_EC_PUBLIC_KEY: c_int = 408;
const NID_ED25519: c_int = 1087;
const NID_ED448: c_int = 1088;
const CMS_DETACHED: c_uint = 0x40;
const CMS_BINARY: c_uint = 0x80;
const CMS_NOATTR: c_uint = 0x100;
const CMS_NOSMIMECAP: c_uint = 0x200;
const CMS_PARTIAL: c_uint = 0x4000;
const EXFLAG_KUSAGE: u32 = 0x2;
const EXFLAG_XKUSAGE: u32 = 0x4;
const EXFLAG_INVALID: u32 = 0x80;
const EXFLAG_CRITICAL: u32 = 0x200;
const KU_DIGITAL_SIGNATURE: u32 = 0x80;
const XKU_CODE_SIGN: u32 = 0x8;
const XKU_ANYEKU: u32 = 0x100;
const ERR_SYSTEM_FLAG: c_ulong = 1 << 31;
const ERR_LIB_OFFSET: u32 = 23;
const ERR_LIB_MASK: c_ulong = 0xff;
const ERR_REASON_MASK: c_ulong = 0x7f_ffff;
const ERR_LIB_PEM: c_ulong = 9;
const PEM_R_NO_START_LINE: c_ulong = 108;

/// The first version of OpenSSL that signs with Ed25519 keys in CMS, as
/// OpenSSL_version_num() counts them: 3.2.0.
pub(crate) const OPENSSL_3_2: c_ulong = 0x3020_0000;

/// The symbol `name`, a name with a NUL at its end, of `library`.
fn symbol(library: NonNull<c_void>, name: &'static str) -> Result<NonNull<c_void>, String> {
    let name = CStr::from_bytes_with_nul(name.as_bytes()).expect("the names end with a NUL");
    // SAFETY: library is a handle of dlopen() that is never closed, and
    // name is a string with a NUL at its end.
    let symbol = unsafe { libc::dlsym(library.as_ptr(), name.as_ptr()) };
    NonNull::new(symbol).ok_or_else(|| format!("{} has no function {}", SONAME, name.to_string_lossy()))
}

/// libcrypto of OpenSSL 3, loaded.
pub(crate) struct Libcrypto(Functions);

/// libcrypto once it was loaded, or why it can't be.
static LIBCRYPTO: OnceLock<Result<Libcrypto, String>> = OnceLock::new();

impl Libcrypto {
    /// libcrypto, which the first call loads, or what dlopen() and
    /// dlsym() say about why it can't be loaded. It is never unloaded.
    pub(crate) fn get() -> Result<&'static Libcrypto, String> {
        LIBCRYPTO.get_or_init(Libcrypto::load).as_ref().map_err(Clone::clone)
    }

    fn load() -> Result<Libcrypto, String> {
        // SAFETY: The name is a string with a NUL at its end. Loading
        // libcrypto runs its constructors, which change nothing that
        // fsmanifest uses.
        let library = unsafe { libc::dlopen(c"libcrypto.so.3".as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
        if let Some(library) = NonNull::new(library) {
            return Functions::find(library).map(Libcrypto);
        }
        // SAFETY: dlerror() takes nothing, and returns NULL or a string
        // with a NUL at its end, which stays valid until the next call of
        // a dl function on this thread. OnceLock runs this on one thread,
        // and the string is copied before anything else is called.
        let error = unsafe { libc::dlerror() };
        if error.is_null() {
            return Err(format!("{} can't be loaded", SONAME));
        }
        // SAFETY: See above.
        Err(unsafe { CStr::from_ptr(error) }.to_string_lossy().into_owned())
    }

    /// The version of the libcrypto that was loaded, as
    /// OpenSSL_version_num() counts them, such as 0x30200000 for 3.2.0.
    pub(crate) fn version_number(&self) -> c_ulong {
        // SAFETY: OpenSSL_version_num() takes nothing.
        unsafe { (self.0.OpenSSL_version_num)() }
    }

    /// `what`, followed by what libcrypto says went wrong on this thread
    /// since its errors were taken last, the oldest first. Takes those
    /// errors.
    pub(crate) fn failed(&self, what: &str) -> String {
        let mut said = what.to_string();
        let mut separator = ": ";
        loop {
            // SAFETY: ERR_get_error() takes nothing and works on the
            // errors of this thread.
            let error = unsafe { (self.0.ERR_get_error)() };
            if error == 0 {
                return said;
            }
            let mut text = [0u8; 256];
            // SAFETY: ERR_error_string_n() writes at most text.len()
            // bytes to text, the NUL at its end included.
            unsafe { (self.0.ERR_error_string_n)(error, text.as_mut_ptr().cast(), text.len()) };
            let text = CStr::from_bytes_until_nul(&text).unwrap_or_default();
            said.push_str(separator);
            said.push_str(&text.to_string_lossy());
            separator = ", ";
        }
    }

    /// Forgets the errors libcrypto has for this thread.
    pub(crate) fn clear_errors(&self) {
        // SAFETY: ERR_clear_error() takes nothing and works on the errors
        // of this thread.
        unsafe { (self.0.ERR_clear_error)() }
    }

    /// Whether the last error of this thread is the one of a PEM block
    /// that isn't there, which is how the end of PEM shows.
    fn no_more_pem(&self) -> bool {
        // SAFETY: ERR_peek_last_error() takes nothing and works on the
        // errors of this thread.
        let error = unsafe { (self.0.ERR_peek_last_error)() };
        error & ERR_SYSTEM_FLAG == 0
            && (error >> ERR_LIB_OFFSET) & ERR_LIB_MASK == ERR_LIB_PEM
            && error & ERR_REASON_MASK == PEM_R_NO_START_LINE
    }

    /// The digest `digest`, which libcrypto keeps.
    fn md(&self, digest: Digest) -> *const sys::EvpMd {
        let md = match digest {
            Digest::Sha256 => self.0.EVP_sha256,
            Digest::Sha512 => self.0.EVP_sha512,
        };
        // SAFETY: The EVP_sha*() functions take nothing and return a
        // digest that libcrypto keeps.
        unsafe { md() }
    }
}

/// A digest that pkcs7 signatures are made with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Digest {
    Sha256,
    Sha512,
}

/// A BIO of libcrypto, with the chain behind it, and with what it borrows
/// for `'a`.
struct Bio<'a> {
    lib: &'static Libcrypto,
    ptr: NonNull<sys::Bio>,
    _borrows: PhantomData<&'a [u8]>,
}

impl<'a> Bio<'a> {
    /// The BIO `ptr`, or None for NULL.
    ///
    /// # Safety
    ///
    /// `ptr` is NULL or a BIO of libcrypto, with the chain behind it, which
    /// the caller owns and hands over, and which reads nothing that lives
    /// shorter than `'a`.
    unsafe fn from_raw(lib: &'static Libcrypto, ptr: *mut sys::Bio) -> Option<Bio<'a>> {
        NonNull::new(ptr).map(|ptr| Bio {
            lib,
            ptr,
            _borrows: PhantomData,
        })
    }

    /// A BIO that reads `bytes`, which it borrows.
    fn of(lib: &'static Libcrypto, bytes: &'a [u8]) -> Result<Bio<'a>, String> {
        let size = c_int::try_from(bytes.len()).map_err(|_| "too large for libcrypto".to_string())?;
        // SAFETY: BIO_new_mem_buf() makes a BIO that reads the size bytes
        // at bytes, which live as long as the BIO, which borrows them.
        let ptr = unsafe { (lib.0.BIO_new_mem_buf)(bytes.as_ptr().cast(), size) };
        // SAFETY: Nobody else has the new BIO, and it reads bytes, which
        // live for 'a.
        unsafe { Bio::from_raw(lib, ptr) }.ok_or_else(|| lib.failed("out of memory"))
    }

    /// Writes as much of `bytes` as one call of BIO_write() takes.
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let size = bytes.len().min(c_int::MAX as usize);
        if size == 0 {
            return Ok(0);
        }
        // SAFETY: The BIO reads size bytes at bytes, which size bytes
        // hold, during the call.
        let written = unsafe { (self.lib.0.BIO_write)(self.ptr.as_ptr(), bytes.as_ptr().cast(), size as c_int) };
        if written != size as c_int {
            return Err(io::Error::other(
                self.lib.failed("libcrypto took less than it was given"),
            ));
        }
        Ok(size)
    }
}

impl Drop for Bio<'_> {
    fn drop(&mut self) {
        // SAFETY: The BIO is owned, and with it the chain behind it.
        unsafe { (self.lib.0.BIO_free_all)(self.ptr.as_ptr()) }
    }
}

/// An X.509 certificate.
pub(crate) struct Certificate {
    lib: &'static Libcrypto,
    ptr: NonNull<sys::X509>,
}

impl Certificate {
    /// The certificates in PEM of `pem`, in their order. PEM blocks of
    /// anything else are passed over, such as one of a private key or a
    /// TRUSTED CERTIFICATE. Fails for a certificate in a PEM block that is
    /// broken or that ends too early.
    pub(crate) fn read_all(lib: &'static Libcrypto, pem: &[u8]) -> Result<Vec<Certificate>, String> {
        let bio = Bio::of(lib, pem)?;
        lib.clear_errors();
        let mut certificates = Vec::new();
        loop {
            // SAFETY: bio reads pem. NULL in place of a certificate asks
            // for a new one, and certificates have no passphrase to ask
            // for.
            let ptr = unsafe { (lib.0.PEM_read_bio_X509)(bio.ptr.as_ptr(), ptr::null_mut(), None, ptr::null_mut()) };
            match NonNull::new(ptr) {
                Some(ptr) => certificates.push(Certificate { lib, ptr }),
                None => break,
            }
        }
        if !lib.no_more_pem() {
            return Err(lib.failed("broken PEM"));
        }
        lib.clear_errors();
        Ok(certificates)
    }

    /// What a verifier of systemd or of erofs-utils finds wrong with the
    /// certificate as one that signs manifests, if anything: one that has
    /// an extension that is invalid, or critical and not understood, as
    /// RFC 5280 4.2 has it, one with an extended key usage that is not
    /// code signing, one with a key usage that doesn't allow digital
    /// signatures, and one with a key of less than 112 bits of security.
    pub(crate) fn problem(&self) -> Option<&'static str> {
        // SAFETY: The certificate is one of libcrypto, which computes and
        // keeps its extensions here, under a lock of its own.
        let flags = unsafe { (self.lib.0.X509_get_extension_flags)(self.ptr.as_ptr()) };
        // SAFETY: As above, with the extensions computed.
        let extended = unsafe { (self.lib.0.X509_get_extended_key_usage)(self.ptr.as_ptr()) };
        // SAFETY: As above.
        let usage = unsafe { (self.lib.0.X509_get_key_usage)(self.ptr.as_ptr()) };
        // SAFETY: X509_get0_pubkey() returns the key of the certificate,
        // which the certificate keeps, or NULL.
        let key = unsafe { (self.lib.0.X509_get0_pubkey)(self.ptr.as_ptr()) };
        // SAFETY: key is a key of libcrypto where it is not NULL.
        let bits = (!key.is_null()).then(|| unsafe { (self.lib.0.EVP_PKEY_get_security_bits)(key) });
        if flags & EXFLAG_INVALID != 0 {
            Some("has an invalid extension")
        } else if flags & EXFLAG_CRITICAL != 0 {
            Some("has a critical extension that isn't understood")
        } else if flags & EXFLAG_XKUSAGE != 0 && extended & (XKU_CODE_SIGN | XKU_ANYEKU) == 0 {
            Some("is not for code signing")
        } else if flags & EXFLAG_KUSAGE != 0 && usage & KU_DIGITAL_SIGNATURE == 0 {
            Some("doesn't allow digital signatures")
        } else if bits.is_none_or(|bits| bits < 112) {
            Some("has a key of less than 112 bits of security")
        } else {
            None
        }
    }

    /// The SHA-256 of the certificate in DER, which the key field of its
    /// pkcs7 signatures has.
    pub(crate) fn sha256(&self) -> Result<[u8; 32], String> {
        let mut hash = [0u8; 32];
        let mut size: c_uint = 0;
        // SAFETY: X509_digest() writes at most the size of the digest,
        // which is 32 for SHA-256, to hash, and that size to size.
        let done = unsafe {
            (self.lib.0.X509_digest)(
                self.ptr.as_ptr(),
                self.lib.md(Digest::Sha256),
                hash.as_mut_ptr(),
                &raw mut size,
            )
        };
        if done != 1 || size != 32 {
            return Err(self.lib.failed("can't take the SHA-256 of the certificate"));
        }
        Ok(hash)
    }
}

impl Drop for Certificate {
    fn drop(&mut self) {
        // SAFETY: The certificate is owned. libcrypto counts what else
        // took it, such as a signature.
        unsafe { (self.lib.0.X509_free)(self.ptr.as_ptr()) }
    }
}

/// The type of a private key, as far as signing with it differs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum KeyType {
    /// An RSA key of rsaEncryption, which signs a digest.
    Rsa,
    /// An EC key, which signs a digest.
    Ec,
    Ed25519,
    Ed448,
    /// Any other, such as one of RSA-PSS, SM2 or DSA.
    Other,
}

/// What gets the passphrase of an encrypted key for [`password_callback()`],
/// once: OpenSSL can try to read a key twice, and asks for it the first
/// time only. The passphrase is wiped when this is dropped.
struct Passphrase<'a> {
    ask: &'a mut dyn FnMut() -> Result<Vec<u8>, String>,
    answer: Option<Result<Vec<u8>, String>>,
}

impl Drop for Passphrase<'_> {
    fn drop(&mut self) {
        if let Some(Ok(passphrase)) = &mut self.answer {
            for byte in passphrase.iter_mut() {
                // SAFETY: byte is a byte of the passphrase, which is ours.
                // The write is volatile, so it isn't left out as one of
                // memory that is freed right away.
                unsafe { ptr::write_volatile(byte, 0) };
            }
        }
    }
}

/// The callback of OpenSSL for a passphrase, a pem_password_cb: writes the
/// passphrase that `passphrase` gets to `buf`, and returns its size, or -1
/// where it gets none, or one larger than the `size` bytes `buf` has room
/// for.
///
/// # Safety
///
/// `buf` has room for `size` bytes, and `passphrase` is a [`Passphrase`]
/// that nothing else uses during the call.
unsafe extern "C" fn password_callback(
    buf: *mut c_char,
    size: c_int,
    _rwflag: c_int,
    passphrase: *mut c_void,
) -> c_int {
    // SAFETY: The caller passes a Passphrase that nothing else uses during
    // the call.
    let passphrase = unsafe { &mut *passphrase.cast::<Passphrase<'_>>() };
    let ask = &mut passphrase.ask;
    let Ok(bytes) = passphrase.answer.get_or_insert_with(ask) else {
        return -1;
    };
    match c_int::try_from(bytes.len()) {
        Ok(len) if len <= size => {
            // SAFETY: buf has room for size bytes, and the passphrase has
            // no more.
            unsafe { ptr::copy_nonoverlapping(bytes.as_ptr(), buf.cast::<u8>(), bytes.len()) };
            len
        }
        _ => -1,
    }
}

/// A private key.
pub(crate) struct PrivateKey {
    lib: &'static Libcrypto,
    ptr: NonNull<sys::EvpPkey>,
}

impl PrivateKey {
    /// The first private key in PEM of `pem`. Where it is encrypted, `ask`
    /// gets its passphrase. OpenSSL never asks for it itself, as it reads
    /// it from standard input where there is no terminal.
    pub(crate) fn read(
        lib: &'static Libcrypto,
        pem: &[u8],
        mut ask: impl FnMut() -> Result<Vec<u8>, String>,
    ) -> Result<PrivateKey, String> {
        let bio = Bio::of(lib, pem)?;
        lib.clear_errors();
        let mut passphrase = Passphrase {
            ask: &mut ask,
            answer: None,
        };
        // SAFETY: bio reads pem. NULL in place of a key asks for a new
        // one. OpenSSL calls password_callback() during the call, if at
        // all, with the Passphrase passed here, which nothing else uses
        // meanwhile.
        let ptr = unsafe {
            (lib.0.PEM_read_bio_PrivateKey)(
                bio.ptr.as_ptr(),
                ptr::null_mut(),
                Some(password_callback),
                (&raw mut passphrase).cast(),
            )
        };
        let key = NonNull::new(ptr).map(|ptr| PrivateKey { lib, ptr });
        match (key, &passphrase.answer) {
            (Some(key), _) => Ok(key),
            (None, Some(Err(problem))) => {
                lib.clear_errors();
                Err(problem.clone())
            }
            (None, _) => Err(lib.failed("no private key in PEM")),
        }
    }

    /// The type of the key.
    pub(crate) fn key_type(&self) -> KeyType {
        // SAFETY: The key is one of libcrypto.
        match unsafe { (self.lib.0.EVP_PKEY_get_base_id)(self.ptr.as_ptr()) } {
            NID_RSA_ENCRYPTION => KeyType::Rsa,
            NID_X9_62_ID_EC_PUBLIC_KEY => KeyType::Ec,
            NID_ED25519 => KeyType::Ed25519,
            NID_ED448 => KeyType::Ed448,
            _ => KeyType::Other,
        }
    }

    /// The name libcrypto has for the type of the key, such as RSA-PSS, if
    /// it has one.
    pub(crate) fn type_name(&self) -> Option<String> {
        // SAFETY: EVP_PKEY_get0_type_name() returns the name of the type
        // of the key, a string with a NUL at its end that libcrypto keeps
        // at least as long as the key, or NULL.
        let name = unsafe { (self.lib.0.EVP_PKEY_get0_type_name)(self.ptr.as_ptr()) };
        // SAFETY: See above.
        (!name.is_null()).then(|| unsafe { CStr::from_ptr(name) }.to_string_lossy().into_owned())
    }
}

impl Drop for PrivateKey {
    fn drop(&mut self) {
        // SAFETY: The key is owned. libcrypto counts what else took it.
        unsafe { (self.lib.0.EVP_PKEY_free)(self.ptr.as_ptr()) }
    }
}

/// A CMS ContentInfo, such as a pkcs7 signature.
pub(crate) struct Cms {
    lib: &'static Libcrypto,
    ptr: NonNull<sys::CmsContentInfo>,
}

impl Cms {
    /// The ContentInfo in DER, as libcrypto encodes it.
    pub(crate) fn to_der(&self) -> Result<Vec<u8>, String> {
        // SAFETY: With NULL in place of where to write it,
        // i2d_CMS_ContentInfo() only counts the bytes of the DER.
        let size = unsafe { (self.lib.0.i2d_CMS_ContentInfo)(self.ptr.as_ptr(), ptr::null_mut()) };
        let size = usize::try_from(size)
            .ok()
            .filter(|&size| size > 0)
            .ok_or_else(|| self.lib.failed("can't encode the signature in DER"))?;
        let mut der = vec![0u8; size];
        let mut cursor = der.as_mut_ptr();
        // SAFETY: i2d_CMS_ContentInfo() writes the size bytes it counted
        // above to cursor, where der has as many, and moves cursor.
        let written = unsafe { (self.lib.0.i2d_CMS_ContentInfo)(self.ptr.as_ptr(), &raw mut cursor) };
        if usize::try_from(written) != Ok(size) {
            return Err(self.lib.failed("can't encode the signature in DER"));
        }
        Ok(der)
    }
}

impl Drop for Cms {
    fn drop(&mut self) {
        // SAFETY: The ContentInfo is owned, and with it its SignerInfos.
        unsafe { (self.lib.0.CMS_ContentInfo_free)(self.ptr.as_ptr()) }
    }
}

/// A pkcs7 signature that is being made: a SignedData that is detached,
/// over data, as systemd makes it, with one signer, and the digest of the
/// content, which goes through its BIO.
pub(crate) struct CmsSigner {
    // The BIO goes before the ContentInfo, as for systemd.
    bio: Bio<'static>,
    cms: Cms,
}

impl CmsSigner {
    /// A signature by the key `key` of `certificate`, which goes into the
    /// signature as well. It is made over the digest `digest` of the
    /// content, or the default one of the key where that is None. It has
    /// signed attributes where `attributes` says so, and the signature is
    /// over them then.
    pub(crate) fn new(
        lib: &'static Libcrypto,
        certificate: &Certificate,
        key: &PrivateKey,
        digest: Option<Digest>,
        attributes: bool,
    ) -> Result<CmsSigner, String> {
        let mut flags = CMS_DETACHED | CMS_BINARY | CMS_PARTIAL | CMS_NOATTR | CMS_NOSMIMECAP;
        if attributes {
            flags &= !CMS_NOATTR;
        }
        // SAFETY: With NULL for the certificate, the key, the other
        // certificates and the content, and with CMS_PARTIAL,
        // CMS_sign() makes a SignedData without signers yet.
        let ptr = unsafe {
            (lib.0.CMS_sign)(
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                flags,
            )
        };
        let cms = Cms {
            lib,
            ptr: NonNull::new(ptr).ok_or_else(|| lib.failed("can't make a pkcs7 signature"))?,
        };
        let md = digest.map_or(ptr::null(), |digest| lib.md(digest));
        // SAFETY: CMS_add1_signer() makes the ContentInfo take the
        // certificate and the key, which libcrypto counts, and returns the
        // SignerInfo, which the ContentInfo keeps, or NULL. NULL in place
        // of md is the default digest of the key.
        let signer =
            unsafe { (lib.0.CMS_add1_signer)(cms.ptr.as_ptr(), certificate.ptr.as_ptr(), key.ptr.as_ptr(), md, flags) };
        if signer.is_null() {
            return Err(lib.failed("can't sign with the key and the certificate"));
        }
        // SAFETY: With NULL in place of the content, CMS_dataInit()
        // returns a BIO that takes the content of detached SignedData and
        // digests it, which the caller owns.
        let bio = unsafe { (lib.0.CMS_dataInit)(cms.ptr.as_ptr(), ptr::null_mut()) };
        // SAFETY: The caller owns the BIO of CMS_dataInit(), which reads
        // nothing.
        let bio = unsafe { Bio::from_raw(lib, bio) }.ok_or_else(|| lib.failed("can't make a pkcs7 signature"))?;
        Ok(CmsSigner { bio, cms })
    }

    /// The signature in DER, over everything that was written to it.
    pub(crate) fn finish(self) -> Result<Vec<u8>, String> {
        let lib = self.cms.lib;
        // SAFETY: The BIO is the one CMS_dataInit() returned for the
        // ContentInfo, and both live until the end of this function.
        if unsafe { (lib.0.CMS_dataFinal)(self.cms.ptr.as_ptr(), self.bio.ptr.as_ptr()) } <= 0 {
            return Err(lib.failed("can't make a pkcs7 signature"));
        }
        self.cms.to_der()
    }
}

impl io::Write for CmsSigner {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.bio.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The JSON of the note that says that fsmanifest loads libcrypto with
/// dlopen(), as UAPI.12 has it, see
/// <https://uapi-group.org/specifications/specs/elf_dlopen_metadata/>.
const DLOPEN_JSON: &str = concat!(
    r#"[{"feature":"pkcs7","description":"pkcs7 signatures of manifests","#,
    r#""priority":"suggested","soname":["libcrypto.so.3"]}]"#
);

/// The size of the description of the note: the JSON with a NUL behind
/// it, padded to 4 bytes.
const DLOPEN_SIZE: usize = (DLOPEN_JSON.len() + 1).next_multiple_of(4);

/// An ELF note, as the note of dlopen() has it: owner FDO.
#[repr(C, align(4))]
struct Note<const SIZE: usize> {
    name_size: u32,
    description_size: u32,
    note_type: u32,
    name: [u8; 4],
    description: [u8; SIZE],
}

/// The description of the note of dlopen(): its JSON, padded with NULs.
const fn dlopen_description() -> [u8; DLOPEN_SIZE] {
    let json = DLOPEN_JSON.as_bytes();
    let mut description = [0; DLOPEN_SIZE];
    let mut i = 0;
    while i < json.len() {
        description[i] = json[i];
        i += 1;
    }
    description
}

/// The note that tells packagers that fsmanifest loads libcrypto.so.3
/// for pkcs7 signatures, as systemd's ELF_NOTE_DLOPEN() makes them.
/// A linker keeps a section of notes even where nothing refers to it.
#[used]
#[link_section = ".note.dlopen"]
static DLOPEN_NOTE: Note<DLOPEN_SIZE> = Note {
    name_size: 4,
    description_size: DLOPEN_JSON.len() as u32 + 1,
    note_type: 0x407c_0c0a,
    name: *b"FDO\0",
    description: dlopen_description(),
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_note_of_dlopen() {
        let note = &DLOPEN_NOTE;
        assert_eq!((note.name_size, &note.name), (4, b"FDO\0"));
        assert_eq!(note.note_type, 0x407c_0c0a);
        let size = note.description_size as usize;
        assert_eq!(&note.description[..size - 1], DLOPEN_JSON.as_bytes());
        // The JSON ends with a NUL, and the padding has NULs alone.
        assert!(note.description[size - 1..].iter().all(|&byte| byte == 0));
        assert_eq!(note.description.len() % 4, 0);
        assert!(note.description.len() - size < 4);
        assert_eq!(size_of::<Note<DLOPEN_SIZE>>(), 16 + DLOPEN_SIZE);
        assert!(DLOPEN_JSON.contains(&format!(r#""soname":["{}"]"#, SONAME)));
    }

    #[test]
    fn the_end_of_pem() {
        // The errors of OpenSSL 3 are the library in bits 23 to 30 and the
        // reason below, and PEM_R_NO_START_LINE is "no start line".
        assert_eq!((ERR_LIB_PEM << ERR_LIB_OFFSET) | PEM_R_NO_START_LINE, 0x0480_006c);
    }
}
