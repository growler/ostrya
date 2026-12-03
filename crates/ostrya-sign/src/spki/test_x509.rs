//! Test-only DER structures of an X.509 certificate. `x509-cert` makes a
//! certificate by a decode of DER alone, so the tests build and change
//! certificates with these structures, which derive the `der` traits.

use der::Sequence;
use der::asn1::BitString;
use x509_cert::Version;
use x509_cert::ext::Extensions;
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
use x509_cert::time::Time;

/// An X.509 `Certificate`.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub(crate) struct TestCertificate {
    pub(crate) tbs_certificate: TestTbsCertificate,
    pub(crate) signature_algorithm: AlgorithmIdentifierOwned,
    pub(crate) signature: BitString,
}

/// An X.509 `TBSCertificate`.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub(crate) struct TestTbsCertificate {
    #[asn1(context_specific = "0", default = "Default::default")]
    pub(crate) version: Version,
    pub(crate) serial_number: SerialNumber,
    pub(crate) signature: AlgorithmIdentifierOwned,
    pub(crate) issuer: Name,
    pub(crate) validity: TestValidity,
    pub(crate) subject: Name,
    pub(crate) subject_public_key_info: SubjectPublicKeyInfoOwned,
    #[asn1(context_specific = "1", tag_mode = "IMPLICIT", optional = "true")]
    pub(crate) issuer_unique_id: Option<BitString>,
    #[asn1(context_specific = "2", tag_mode = "IMPLICIT", optional = "true")]
    pub(crate) subject_unique_id: Option<BitString>,
    #[asn1(context_specific = "3", tag_mode = "EXPLICIT", optional = "true")]
    pub(crate) extensions: Option<Extensions>,
}

/// An X.509 `Validity`, with each time in the form it is given.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Sequence)]
pub(crate) struct TestValidity {
    pub(crate) not_before: Time,
    pub(crate) not_after: Time,
}
