// SPDX-License-Identifier: LGPL-2.1-or-later
//! libcrypto of OpenSSL 3, which makes and verifies pkcs7 signatures.
//!
//! fsmanifest doesn't link it. It loads it with dlopen() the first time a
//! command needs it, so fsmanifest runs without it, and only signing and
//! verifying with pkcs7 fails there. This is one of the two modules of
//! fsmanifest with unsafe code, signals is the other. The functions of
//! libcrypto it calls are declared below as the headers of OpenSSL 3
//! declare them, and the types below call them and free what they return.
//! No pointer of libcrypto leaves the module.

#![allow(unsafe_code)]

use std::ffi::{c_char, c_int, c_long, c_uint, c_ulong, c_void, CStr};
use std::io;
use std::marker::PhantomData;
use std::mem::ManuallyDrop;
use std::ops::Deref;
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

    opaque!(
        Asn1Object,
        Bio,
        BioMethod,
        CmsContentInfo,
        CmsSignerInfo,
        EvpMd,
        EvpPkey,
        Stack,
        X509,
        X509Algor
    );

    /// What OpenSSL calls for a passphrase, a pem_password_cb.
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
    OBJ_obj2nid(*const sys::Asn1Object) -> c_int;
    OBJ_nid2obj(c_int) -> *mut sys::Asn1Object;
    OPENSSL_sk_num(*const sys::Stack) -> c_int;
    OPENSSL_sk_value(*const sys::Stack, c_int) -> *mut c_void;
    BIO_new(*const sys::BioMethod) -> *mut sys::Bio;
    BIO_new_mem_buf(*const c_void, c_int) -> *mut sys::Bio;
    BIO_s_null() -> *const sys::BioMethod;
    BIO_f_md() -> *const sys::BioMethod;
    BIO_ctrl(*mut sys::Bio, c_int, c_long, *mut c_void) -> c_long;
    BIO_push(*mut sys::Bio, *mut sys::Bio) -> *mut sys::Bio;
    BIO_write(*mut sys::Bio, *const c_void, c_int) -> c_int;
    BIO_free_all(*mut sys::Bio);
    EVP_sha256() -> *const sys::EvpMd;
    EVP_sha384() -> *const sys::EvpMd;
    EVP_sha512() -> *const sys::EvpMd;
    EVP_PKEY_get_base_id(*const sys::EvpPkey) -> c_int;
    EVP_PKEY_get0_type_name(*const sys::EvpPkey) -> *const c_char;
    EVP_PKEY_is_a(*const sys::EvpPkey, *const c_char) -> c_int;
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
    X509_ALGOR_get0(*mut *const sys::Asn1Object, *mut c_int, *mut *const c_void, *const sys::X509Algor);
    CMS_sign(*mut sys::X509, *mut sys::EvpPkey, *mut sys::Stack, *mut sys::Bio, c_uint) -> *mut sys::CmsContentInfo;
    CMS_add1_signer(*mut sys::CmsContentInfo, *mut sys::X509, *mut sys::EvpPkey, *const sys::EvpMd, c_uint) -> *mut sys::CmsSignerInfo;
    CMS_dataInit(*mut sys::CmsContentInfo, *mut sys::Bio) -> *mut sys::Bio;
    CMS_dataFinal(*mut sys::CmsContentInfo, *mut sys::Bio) -> c_int;
    d2i_CMS_ContentInfo(*mut *mut sys::CmsContentInfo, *mut *const u8, c_long) -> *mut sys::CmsContentInfo;
    i2d_CMS_ContentInfo(*const sys::CmsContentInfo, *mut *mut u8) -> c_int;
    CMS_ContentInfo_free(*mut sys::CmsContentInfo);
    CMS_get0_type(*const sys::CmsContentInfo) -> *const sys::Asn1Object;
    CMS_get0_eContentType(*mut sys::CmsContentInfo) -> *const sys::Asn1Object;
    CMS_is_detached(*mut sys::CmsContentInfo) -> c_int;
    CMS_get0_SignerInfos(*mut sys::CmsContentInfo) -> *mut sys::Stack;
    CMS_signed_get_attr_count(*const sys::CmsSignerInfo) -> c_int;
    CMS_signed_get0_data_by_OBJ(*const sys::CmsSignerInfo, *const sys::Asn1Object, c_int, c_int) -> *mut c_void;
    CMS_SignerInfo_get0_algs(*mut sys::CmsSignerInfo, *mut *mut sys::EvpPkey, *mut *mut sys::X509, *mut *mut sys::X509Algor, *mut *mut sys::X509Algor);
    CMS_SignerInfo_set1_signer_cert(*mut sys::CmsSignerInfo, *mut sys::X509);
    CMS_SignerInfo_verify(*mut sys::CmsSignerInfo) -> c_int;
    CMS_SignerInfo_verify_content(*mut sys::CmsSignerInfo, *mut sys::Bio) -> c_int;
}

// The values of the headers of OpenSSL 3 that fsmanifest passes and
// compares.
const NID_RSA_ENCRYPTION: c_int = 6;
const NID_PKCS7_DATA: c_int = 21;
const NID_PKCS7_SIGNED: c_int = 22;
const NID_PKCS9_CONTENT_TYPE: c_int = 50;
const NID_X9_62_ID_EC_PUBLIC_KEY: c_int = 408;
const NID_ED25519: c_int = 1087;
const NID_ED448: c_int = 1088;
const V_ASN1_OBJECT: c_int = 6;
const BIO_C_SET_MD: c_int = 111;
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

/// The first version of OpenSSL that signs with Ed25519, ML-DSA and SLH-DSA
/// keys in CMS, as OpenSSL_version_num() counts them: 3.5.0, which brought
/// ML-DSA and SLH-DSA, and whose CMS signs the signed attributes themselves
/// with a key that takes no digest.
pub(crate) const OPENSSL_3_5: c_ulong = 0x3050_0000;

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
    /// OpenSSL_version_num() counts them, such as 0x30500000 for 3.5.0.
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
            Digest::Sha384 => self.0.EVP_sha384,
            Digest::Sha512 => self.0.EVP_sha512,
        };
        // SAFETY: The EVP_sha*() functions take nothing and return a
        // digest that libcrypto keeps.
        unsafe { md() }
    }

    /// The number of the object `object`, or 0, NID_undef, for none.
    ///
    /// # Safety
    ///
    /// `object` is NULL or an object of libcrypto that lives for the call.
    unsafe fn nid(&self, object: *const sys::Asn1Object) -> c_int {
        // SAFETY: OBJ_obj2nid() takes an object of libcrypto or NULL, for
        // which it returns NID_undef, and the caller passes one of them.
        unsafe { (self.0.OBJ_obj2nid)(object) }
    }
}

/// A digest that pkcs7 signatures are made with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Digest {
    Sha256,
    Sha384,
    Sha512,
}

impl Digest {
    /// The digests a pkcs7 signature can use, as for systemd and
    /// erofs-utils.
    const ALL: [Digest; 3] = [Digest::Sha256, Digest::Sha384, Digest::Sha512];
}

/// What a BIO that [`Bio::new()`] makes does.
#[derive(Clone, Copy, Debug)]
enum BioKind {
    /// It takes what is written to it, and keeps nothing: BIO_s_null().
    Null,
    /// It takes the digest of what goes through it: BIO_f_md().
    Md,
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

    /// A new BIO of the kind `kind`.
    fn new(lib: &'static Libcrypto, kind: BioKind) -> Result<Bio<'a>, String> {
        let method = match kind {
            BioKind::Null => lib.0.BIO_s_null,
            BioKind::Md => lib.0.BIO_f_md,
        };
        // SAFETY: BIO_s_null() and BIO_f_md() take nothing and return a
        // method of BIOs that libcrypto keeps, and BIO_new() makes a BIO
        // of it.
        let ptr = unsafe { (lib.0.BIO_new)(method()) };
        // SAFETY: Nobody else has the new BIO, and it reads nothing.
        unsafe { Bio::from_raw(lib, ptr) }.ok_or_else(|| lib.failed("out of memory"))
    }

    /// The BIO, which the caller owns from now on.
    fn into_raw(self) -> *mut sys::Bio {
        ManuallyDrop::new(self).ptr.as_ptr()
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
    /// broken, encrypted, or that ends too early.
    pub(crate) fn read_all(lib: &'static Libcrypto, pem: &[u8]) -> Result<Vec<Certificate>, String> {
        let bio = Bio::of(lib, pem)?;
        lib.clear_errors();
        let mut certificates = Vec::new();
        loop {
            // SAFETY: bio reads pem. NULL in place of a certificate asks
            // for a new one. no_passphrase() takes none of its arguments.
            let ptr = unsafe {
                (lib.0.PEM_read_bio_X509)(bio.ptr.as_ptr(), ptr::null_mut(), Some(no_passphrase), ptr::null_mut())
            };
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
    /// signatures, one with a key that libcrypto can't read, such as one of
    /// ML-DSA before OpenSSL 3.5, and one with a key of less than 112 bits
    /// of security.
    pub(crate) fn problem(&self) -> Option<&'static str> {
        // SAFETY: The certificate is one of libcrypto, which computes and
        // keeps its extensions here, under a lock of its own.
        let flags = unsafe { (self.lib.0.X509_get_extension_flags)(self.ptr.as_ptr()) };
        // SAFETY: As above, with the extensions computed.
        let extended = unsafe { (self.lib.0.X509_get_extended_key_usage)(self.ptr.as_ptr()) };
        // SAFETY: As above.
        let usage = unsafe { (self.lib.0.X509_get_key_usage)(self.ptr.as_ptr()) };
        // SAFETY: X509_get0_pubkey() returns the key of the certificate,
        // which the certificate keeps, or NULL where libcrypto can't read
        // it.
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
        } else {
            match bits {
                None => Some("has a key that libcrypto can't read"),
                Some(bits) if bits < 112 => Some("has a key of less than 112 bits of security"),
                Some(_) => None,
            }
        }
    }

    /// Whether the key of the certificate is one of Ed25519.
    pub(crate) fn has_ed25519_key(&self) -> bool {
        // SAFETY: X509_get0_pubkey() returns the key of the certificate,
        // which the certificate keeps, or NULL where libcrypto can't read
        // it.
        let key = unsafe { (self.lib.0.X509_get0_pubkey)(self.ptr.as_ptr()) };
        // SAFETY: key is a key of libcrypto where it is not NULL.
        !key.is_null() && unsafe { (self.lib.0.EVP_PKEY_get_base_id)(key) } == NID_ED25519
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

/// The type of a private key that pkcs7 knows, as far as signing with it
/// differs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum KeyType {
    /// An RSA key of rsaEncryption, which signs a digest.
    Rsa,
    /// An EC key, which signs a digest.
    Ec,
    Ed25519,
    Ed448,
    /// An ML-DSA key of FIPS 204, of any of its parameter sets.
    MlDsa,
    /// An SLH-DSA key of FIPS 205 of a parameter set that hashes with SHA-2,
    /// with the digest RFC 9814 has for the set in CMS: SHA-256 for the sets
    /// of 128 bits, and SHA-512 for those of 192 and 256 bits.
    SlhDsaSha2(Digest),
    /// An SLH-DSA key of a parameter set that hashes with SHAKE.
    SlhDsaShake,
}

/// The parameter sets of ML-DSA and SLH-DSA by the names libcrypto has for
/// them, with the type of their keys. EVP_PKEY_get_base_id() gives 0 for
/// these keys, which have no legacy ASN.1 method in libcrypto, so they are
/// told apart by their names. Their NIDs exist only from OpenSSL 3.5 on.
const PARAMETER_SETS: [(&CStr, KeyType); 15] = [
    (c"ML-DSA-44", KeyType::MlDsa),
    (c"ML-DSA-65", KeyType::MlDsa),
    (c"ML-DSA-87", KeyType::MlDsa),
    (c"SLH-DSA-SHA2-128s", KeyType::SlhDsaSha2(Digest::Sha256)),
    (c"SLH-DSA-SHA2-128f", KeyType::SlhDsaSha2(Digest::Sha256)),
    (c"SLH-DSA-SHA2-192s", KeyType::SlhDsaSha2(Digest::Sha512)),
    (c"SLH-DSA-SHA2-192f", KeyType::SlhDsaSha2(Digest::Sha512)),
    (c"SLH-DSA-SHA2-256s", KeyType::SlhDsaSha2(Digest::Sha512)),
    (c"SLH-DSA-SHA2-256f", KeyType::SlhDsaSha2(Digest::Sha512)),
    (c"SLH-DSA-SHAKE-128s", KeyType::SlhDsaShake),
    (c"SLH-DSA-SHAKE-128f", KeyType::SlhDsaShake),
    (c"SLH-DSA-SHAKE-192s", KeyType::SlhDsaShake),
    (c"SLH-DSA-SHAKE-192f", KeyType::SlhDsaShake),
    (c"SLH-DSA-SHAKE-256s", KeyType::SlhDsaShake),
    (c"SLH-DSA-SHAKE-256f", KeyType::SlhDsaShake),
];

/// Bytes that are overwritten with zeroes when they go away, such as a
/// passphrase. Their buffer has room for as many as they are made for, and
/// they never move to a larger one, which would leave them behind in the
/// one before.
pub(crate) struct WipedBytes(Vec<u8>);

impl WipedBytes {
    /// No bytes yet, with room for `capacity` of them.
    pub(crate) fn with_capacity(capacity: usize) -> WipedBytes {
        WipedBytes(Vec::with_capacity(capacity))
    }

    /// Appends `byte`, for which there is room.
    pub(crate) fn push(&mut self, byte: u8) {
        debug_assert!(self.0.len() < self.0.capacity());
        self.0.push(byte);
    }
}

impl Deref for WipedBytes {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for WipedBytes {
    fn drop(&mut self) {
        for byte in self.0.iter_mut() {
            // SAFETY: byte is one of ours. The write is volatile, so it
            // isn't left out as one of memory that is freed right away.
            unsafe { ptr::write_volatile(byte, 0) };
        }
    }
}

/// What gets the passphrase of an encrypted key for [`password_callback()`],
/// once: OpenSSL can try to read a key twice, and asks for it the first
/// time only. The passphrase is wiped when this is dropped.
struct Passphrase<'a> {
    ask: &'a mut dyn FnMut() -> Result<WipedBytes, String>,
    answer: Option<Result<WipedBytes, String>>,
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

/// The callback of OpenSSL for a passphrase where there is none: that of
/// a certificate. Without it OpenSSL asks for one itself where a PEM block
/// is encrypted, and reads it from standard input where there is no
/// terminal. Its -1 makes such a block one that is broken.
extern "C" fn no_passphrase(_buf: *mut c_char, _size: c_int, _rwflag: c_int, _userdata: *mut c_void) -> c_int {
    -1
}

/// A private key.
pub(crate) struct PrivateKey {
    lib: &'static Libcrypto,
    ptr: NonNull<sys::EvpPkey>,
}

impl PrivateKey {
    /// The first private key in PEM of `pem`. Where it is encrypted, `ask`
    /// gets its passphrase, and not OpenSSL, which would read it from
    /// standard input where there is no terminal.
    pub(crate) fn read(
        lib: &'static Libcrypto,
        pem: &[u8],
        mut ask: impl FnMut() -> Result<WipedBytes, String>,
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

    /// The type of the key, None for a key of another type, such as one of
    /// RSA-PSS, SM2 or DSA.
    pub(crate) fn key_type(&self) -> Option<KeyType> {
        // SAFETY: The key is one of libcrypto.
        match unsafe { (self.lib.0.EVP_PKEY_get_base_id)(self.ptr.as_ptr()) } {
            NID_RSA_ENCRYPTION => Some(KeyType::Rsa),
            NID_X9_62_ID_EC_PUBLIC_KEY => Some(KeyType::Ec),
            NID_ED25519 => Some(KeyType::Ed25519),
            NID_ED448 => Some(KeyType::Ed448),
            _ => PARAMETER_SETS
                .iter()
                .find(|(name, _)| self.is_a(name))
                .map(|&(_, key_type)| key_type),
        }
    }

    /// Whether the key is of the type `name`, by any name libcrypto has
    /// for the type.
    fn is_a(&self, name: &CStr) -> bool {
        // SAFETY: The key is one of libcrypto, and name a string with a NUL
        // at its end, which EVP_PKEY_is_a() only reads.
        unsafe { (self.lib.0.EVP_PKEY_is_a)(self.ptr.as_ptr(), name.as_ptr()) == 1 }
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
    /// The ContentInfo in DER at the start of `der`, and how many bytes of
    /// `der` it takes, or None where libcrypto finds none there.
    pub(crate) fn parse(lib: &'static Libcrypto, der: &[u8]) -> Option<(Cms, usize)> {
        let size = c_long::try_from(der.len()).ok()?;
        let start = der.as_ptr();
        let mut cursor = start;
        // SAFETY: d2i_CMS_ContentInfo() reads at most size bytes at
        // cursor, which der holds, and moves cursor past those it takes.
        // NULL in place of a ContentInfo asks for a new one.
        let ptr = unsafe { (lib.0.d2i_CMS_ContentInfo)(ptr::null_mut(), &raw mut cursor, size) };
        let cms = Cms {
            lib,
            ptr: NonNull::new(ptr)?,
        };
        // SAFETY: cursor points into der, or right behind it.
        let taken = unsafe { cursor.offset_from(start) };
        Some((cms, usize::try_from(taken).ok()?))
    }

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

    /// Whether the ContentInfo is SignedData.
    pub(crate) fn is_signed_data(&self) -> bool {
        // SAFETY: CMS_get0_type() returns the type of the ContentInfo,
        // which it keeps.
        let content_type = unsafe { (self.lib.0.CMS_get0_type)(self.ptr.as_ptr()) };
        // SAFETY: content_type is the type the ContentInfo keeps.
        unsafe { self.lib.nid(content_type) == NID_PKCS7_SIGNED }
    }

    /// Whether the content is of the type data, eContentType id-data.
    pub(crate) fn is_over_data(&mut self) -> bool {
        // SAFETY: CMS_get0_eContentType() returns the type of the content,
        // which the ContentInfo keeps, or NULL for a ContentInfo without
        // one.
        let content_type = unsafe { (self.lib.0.CMS_get0_eContentType)(self.ptr.as_ptr()) };
        // SAFETY: content_type is the type the ContentInfo keeps, or NULL.
        unsafe { self.lib.nid(content_type) == NID_PKCS7_DATA }
    }

    /// Whether the ContentInfo is detached, without the content.
    pub(crate) fn is_detached(&mut self) -> bool {
        // SAFETY: CMS_is_detached() takes any ContentInfo, and returns -1
        // for one without content.
        unsafe { (self.lib.0.CMS_is_detached)(self.ptr.as_ptr()) == 1 }
    }

    /// The SignerInfos of SignedData, none for anything else.
    fn signer_infos(&mut self) -> *mut sys::Stack {
        // SAFETY: CMS_get0_SignerInfos() returns the SignerInfos of
        // SignedData, which it keeps, and NULL for anything else.
        unsafe { (self.lib.0.CMS_get0_SignerInfos)(self.ptr.as_ptr()) }
    }

    /// How many signers SignedData has.
    pub(crate) fn signers(&mut self) -> usize {
        let infos = self.signer_infos();
        // SAFETY: OPENSSL_sk_num() takes a stack or NULL, for which it
        // returns -1.
        let count = unsafe { (self.lib.0.OPENSSL_sk_num)(infos) };
        usize::try_from(count).unwrap_or(0)
    }

    /// The signer `index` of SignedData.
    pub(crate) fn signer(&mut self, index: usize) -> Option<SignerInfo<'_>> {
        let index = c_int::try_from(index).ok()?;
        let infos = self.signer_infos();
        // SAFETY: OPENSSL_sk_value() takes a stack or NULL, and returns
        // NULL for an index past its end. The SignerInfos of a
        // ContentInfo are SignerInfos.
        let ptr = unsafe { (self.lib.0.OPENSSL_sk_value)(infos, index) };
        NonNull::new(ptr.cast()).map(|ptr| SignerInfo {
            lib: self.lib,
            ptr,
            _cms: PhantomData,
        })
    }
}

impl Drop for Cms {
    fn drop(&mut self) {
        // SAFETY: The ContentInfo is owned, and with it its SignerInfos.
        unsafe { (self.lib.0.CMS_ContentInfo_free)(self.ptr.as_ptr()) }
    }
}

/// A signer of SignedData, which belongs to its ContentInfo.
pub(crate) struct SignerInfo<'a> {
    lib: &'static Libcrypto,
    ptr: NonNull<sys::CmsSignerInfo>,
    _cms: PhantomData<&'a mut Cms>,
}

impl SignerInfo<'_> {
    /// Whether the signer has signed attributes, which its signature is
    /// over then, and which carry the digest of the content.
    pub(crate) fn has_signed_attributes(&self) -> bool {
        // SAFETY: CMS_signed_get_attr_count() returns -1 for a SignerInfo
        // without signed attributes.
        unsafe { (self.lib.0.CMS_signed_get_attr_count)(self.ptr.as_ptr()) >= 0 }
    }

    /// Whether the signed attributes have exactly one contentType, and
    /// that is id-data.
    pub(crate) fn content_type_is_data(&self) -> bool {
        // SAFETY: OBJ_nid2obj() returns the object of a number libcrypto
        // knows, which it keeps.
        let oid = unsafe { (self.lib.0.OBJ_nid2obj)(NID_PKCS9_CONTENT_TYPE) };
        if oid.is_null() {
            return false;
        }
        // SAFETY: With -3 for lastpos, CMS_signed_get0_data_by_OBJ()
        // returns the value of the one attribute of the type oid, which
        // the SignerInfo keeps, where there is exactly one and its value
        // is of the type V_ASN1_OBJECT, so an object, and NULL otherwise.
        let value = unsafe { (self.lib.0.CMS_signed_get0_data_by_OBJ)(self.ptr.as_ptr(), oid, -3, V_ASN1_OBJECT) };
        // SAFETY: value is the object the SignerInfo keeps, or NULL.
        unsafe { self.lib.nid(value.cast()) == NID_PKCS7_DATA }
    }

    /// Whether the algorithm of the signature is Ed25519.
    pub(crate) fn signature_is_ed25519(&self) -> bool {
        let mut algorithm = ptr::null_mut();
        // SAFETY: CMS_SignerInfo_get0_algs() stores the algorithm of the
        // signature, which the SignerInfo keeps, and nothing for the NULLs.
        unsafe {
            (self.lib.0.CMS_SignerInfo_get0_algs)(
                self.ptr.as_ptr(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                &raw mut algorithm,
            );
        }
        if algorithm.is_null() {
            return false;
        }
        let mut object = ptr::null();
        // SAFETY: X509_ALGOR_get0() stores the object of the algorithm,
        // which the algorithm keeps, and nothing else with NULL for the
        // type.
        unsafe { (self.lib.0.X509_ALGOR_get0)(&raw mut object, ptr::null_mut(), ptr::null_mut(), algorithm) };
        // SAFETY: object is the object the SignerInfo keeps, or NULL.
        unsafe { self.lib.nid(object) == NID_ED25519 }
    }

    /// Whether the signer signed what went through `digests` with the key
    /// of `certificate`, whatever certificate it names: its signature over
    /// the signed attributes where `attributes` says it has them, and the
    /// digest of the content, which they have or it is over.
    pub(crate) fn verify(&mut self, certificate: &Certificate, digests: &mut Digests, attributes: bool) -> bool {
        // SAFETY: CMS_SignerInfo_set1_signer_cert() makes the SignerInfo
        // take the certificate, which libcrypto counts, so it may go
        // before the SignerInfo.
        unsafe { (self.lib.0.CMS_SignerInfo_set1_signer_cert)(self.ptr.as_ptr(), certificate.ptr.as_ptr()) };
        // SAFETY: CMS_SignerInfo_verify() verifies the signature over the
        // signed attributes with the key of the certificate it took.
        if attributes && unsafe { (self.lib.0.CMS_SignerInfo_verify)(self.ptr.as_ptr()) } <= 0 {
            return false;
        }
        // SAFETY: CMS_SignerInfo_verify_content() takes the digest it needs
        // from a copy of the context of the BIO of digests that has it,
        // and changes nothing of digests.
        unsafe { (self.lib.0.CMS_SignerInfo_verify_content)(self.ptr.as_ptr(), digests.0.ptr.as_ptr()) > 0 }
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

/// The digests that a pkcs7 signature can be over, of everything written
/// to it. Which one a signature uses is known only once the signatures
/// are read, behind the signed part, so the signed part goes through each
/// of them, as for systemd and erofs-utils, and is never kept.
pub(crate) struct Digests(Bio<'static>);

impl Digests {
    pub(crate) fn new(lib: &'static Libcrypto) -> Result<Digests, String> {
        let mut chain = Bio::new(lib, BioKind::Null)?;
        for digest in Digest::ALL {
            let bio = Bio::new(lib, BioKind::Md)?;
            // SAFETY: BIO_set_md() is BIO_ctrl() with BIO_C_SET_MD and the
            // digest, which libcrypto keeps, on a BIO of BIO_f_md().
            let set = unsafe { (lib.0.BIO_ctrl)(bio.ptr.as_ptr(), BIO_C_SET_MD, 0, lib.md(digest).cast_mut().cast()) };
            if set <= 0 {
                return Err(lib.failed("can't set up the digests of pkcs7 signatures"));
            }
            // SAFETY: BIO_push() puts the chain behind bio and returns bio,
            // which owns the chain then.
            unsafe { (lib.0.BIO_push)(bio.ptr.as_ptr(), chain.into_raw()) };
            chain = bio;
        }
        Ok(Digests(chain))
    }
}

impl io::Write for Digests {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.write(bytes)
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

    #[test]
    fn the_parameter_sets() {
        // RFC 9814 4 has SHA-256 for the sets of SHA-2 of 128 bits, and
        // SHA-512 for those of 192 and 256 bits.
        let sha256 = KeyType::SlhDsaSha2(Digest::Sha256);
        let sha512 = KeyType::SlhDsaSha2(Digest::Sha512);
        assert_eq!(
            PARAMETER_SETS.map(|(name, key_type)| (name.to_str().unwrap(), key_type)),
            [
                ("ML-DSA-44", KeyType::MlDsa),
                ("ML-DSA-65", KeyType::MlDsa),
                ("ML-DSA-87", KeyType::MlDsa),
                ("SLH-DSA-SHA2-128s", sha256),
                ("SLH-DSA-SHA2-128f", sha256),
                ("SLH-DSA-SHA2-192s", sha512),
                ("SLH-DSA-SHA2-192f", sha512),
                ("SLH-DSA-SHA2-256s", sha512),
                ("SLH-DSA-SHA2-256f", sha512),
                ("SLH-DSA-SHAKE-128s", KeyType::SlhDsaShake),
                ("SLH-DSA-SHAKE-128f", KeyType::SlhDsaShake),
                ("SLH-DSA-SHAKE-192s", KeyType::SlhDsaShake),
                ("SLH-DSA-SHAKE-192f", KeyType::SlhDsaShake),
                ("SLH-DSA-SHAKE-256s", KeyType::SlhDsaShake),
                ("SLH-DSA-SHAKE-256f", KeyType::SlhDsaShake),
            ]
        );
    }
}
