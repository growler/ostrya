//! The signature arrays of a detached-metadata dict, and the X.509 chains
//! and CRLs that a signature carries.

use std::sync::Arc;

use ostrya_core::{Type, Value};

use crate::{Error, Result};

/// The GVariant type of a per-engine signature array in the detached-metadata
/// dict: an array of signature blobs.
const SIGNATURE_ARRAY_SIGNATURE: &str = "aay";

/// The detached-metadata key of the X.509 certificate chains.
///
/// The value is a variant that holds an `aaay`. Each element is one chain:
/// the DER of each certificate, the leaf certificate first, then the
/// intermediate certificates.
pub const X509_CHAINS_KEY: &str = "ostrya.x509.chains";

/// The detached-metadata key of the X.509 CRLs.
///
/// The value is a variant that holds an `aay`. Each element is the DER of
/// one CRL.
pub const X509_CRLS_KEY: &str = "ostrya.x509.crls";

/// The number of chains that a detached-metadata dict holds at most under
/// [`X509_CHAINS_KEY`].
pub const MAX_X509_CHAINS: usize = 16;

/// The number of certificates that one chain holds at most.
pub const MAX_X509_CHAIN_CERTIFICATES: usize = 8;

/// The size of the DER of one certificate at most, in bytes.
pub const MAX_X509_CERTIFICATE: usize = 64 * 1024;

/// The number of CRLs that a detached-metadata dict holds at most under
/// [`X509_CRLS_KEY`].
pub const MAX_X509_CRLS: usize = 16;

/// The size of the DER of one CRL at most, in bytes.
pub const MAX_X509_CRL: usize = 1024 * 1024;

/// The ceiling of a PEM file of CRLs, in bytes.
///
/// The PEM text of a CRL of [`MAX_X509_CRL`] bytes is about 1.36 MiB. A file
/// of chains has the ceiling of a key file,
/// [`MAX_KEY_FILE`](crate::MAX_KEY_FILE).
pub const MAX_X509_CRL_FILE: u64 = 1536 * 1024;

/// The GVariant type of the chains in the detached-metadata dict.
const CHAINS_SIGNATURE: &str = "aaay";

/// The GVariant type of the CRLs in the detached-metadata dict.
const CRLS_SIGNATURE: &str = "aay";

/// The X.509 certificate chains and the CRLs that a signer adds beside its
/// signature.
///
/// [`append_x509`] adds them to a detached-metadata dict, under
/// [`X509_CHAINS_KEY`] and [`X509_CRLS_KEY`]. A chain belongs to a signature
/// through the key of its leaf certificate. The position of a chain in the
/// array has no meaning.
///
/// [`new`](Self::new) checks the limits and removes the duplicates. Two
/// chains are equal when they hold the same number of certificates and each
/// certificate is byte-equal. A chain that is a prefix of another chain is a
/// different chain.
///
/// A clone shares the chains and the CRLs, and copies no DER.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct X509Attachments {
    /// The chains, each the DER of its certificates, the leaf first.
    chains: Arc<[Vec<Vec<u8>>]>,
    /// The DER of each CRL.
    crls: Arc<[Vec<u8>]>,
}

impl X509Attachments {
    /// Creates the attachments of `chains` and `crls`.
    ///
    /// Each chain holds the DER of each certificate, the leaf certificate
    /// first. Each item of `crls` is the DER of one CRL. The function keeps
    /// the first of two equal chains, and the first of two byte-equal CRLs.
    /// It does not decode a certificate or a CRL. The readers of the spki
    /// engine with the feature `x509`, `X509Chain::from_pem` and
    /// `x509_crls`, decode them.
    ///
    /// # Errors
    ///
    /// [`Error::Signature`] in these conditions:
    ///
    /// - A chain holds no certificate.
    /// - A chain holds more than [`MAX_X509_CHAIN_CERTIFICATES`]
    ///   certificates.
    /// - A certificate is larger than [`MAX_X509_CERTIFICATE`] bytes.
    /// - A CRL is larger than [`MAX_X509_CRL`] bytes.
    /// - After the duplicates are removed, the attachments hold more than
    ///   [`MAX_X509_CHAINS`] chains or more than [`MAX_X509_CRLS`] CRLs. The
    ///   function stops at the first chain or CRL over the limit.
    pub fn new(chains: Vec<Vec<Vec<u8>>>, crls: Vec<Vec<u8>>) -> Result<X509Attachments> {
        let mut unique_chains: Vec<Vec<Vec<u8>>> = Vec::new();
        for (index, chain) in chains.into_iter().enumerate() {
            check_chain(&chain).map_err(|reason| {
                Error::Signature(format!("x509 chain {}: {reason}", index + 1))
            })?;
            if !unique_chains.contains(&chain) {
                if unique_chains.len() == MAX_X509_CHAINS {
                    return Err(Error::Signature(format!(
                        "x509 chains: more than {MAX_X509_CHAINS} different chains"
                    )));
                }
                unique_chains.push(chain);
            }
        }
        let mut unique_crls: Vec<Vec<u8>> = Vec::new();
        for (index, crl) in crls.into_iter().enumerate() {
            if crl.len() > MAX_X509_CRL {
                return Err(Error::Signature(format!(
                    "x509 CRL {}: the CRL is larger than {MAX_X509_CRL} bytes",
                    index + 1
                )));
            }
            if !unique_crls.contains(&crl) {
                if unique_crls.len() == MAX_X509_CRLS {
                    return Err(Error::Signature(format!(
                        "x509 CRLs: more than {MAX_X509_CRLS} different CRLs"
                    )));
                }
                unique_crls.push(crl);
            }
        }
        Ok(X509Attachments {
            chains: unique_chains.into(),
            crls: unique_crls.into(),
        })
    }

    /// Returns the chains, each the DER of its certificates, the leaf first.
    pub fn chains(&self) -> &[Vec<Vec<u8>>] {
        &self.chains
    }

    /// Returns the DER of each CRL.
    pub fn crls(&self) -> &[Vec<u8>] {
        &self.crls
    }

    /// Returns `true` if the attachments hold no chain and no CRL.
    pub fn is_empty(&self) -> bool {
        self.chains.is_empty() && self.crls.is_empty()
    }
}

/// Returns the reason that the chain `chain` is over a limit, or that it
/// holds no certificate.
fn check_chain(chain: &[Vec<u8>]) -> std::result::Result<(), String> {
    if chain.is_empty() {
        return Err("the chain holds no certificate".into());
    }
    if chain.len() > MAX_X509_CHAIN_CERTIFICATES {
        return Err(format!(
            "the chain holds {} certificates, more than {MAX_X509_CHAIN_CERTIFICATES}",
            chain.len()
        ));
    }
    if let Some(number) = chain.iter().position(|c| c.len() > MAX_X509_CERTIFICATE) {
        return Err(format!(
            "certificate {} is larger than {MAX_X509_CERTIFICATE} bytes",
            number + 1
        ));
    }
    Ok(())
}

/// Appends the chains and the CRLs of `attachments` to a detached-metadata
/// dict.
///
/// The function appends each chain of `attachments` to the array under
/// [`X509_CHAINS_KEY`], and each CRL to the array under [`X509_CRLS_KEY`],
/// in order. It does not append a chain that is equal to a chain of the
/// array, or a CRL that is byte-equal to a CRL of the array.
/// [`X509Attachments`] states the equality of two chains. The other entries
/// of `dict` stay unchanged.
///
/// # Layout
///
/// The value under [`X509_CHAINS_KEY`] is a variant that holds an `aaay`.
/// The value under [`X509_CRLS_KEY`] is a variant that holds an `aay`. The
/// function uses the first entry of each key. If no entry has the key, it
/// adds a new entry at the end of the dict, the chains before the CRLs. If
/// `attachments` holds no chain, the function does not touch the key of the
/// chains. The same rule applies to the CRLs.
///
/// A caller appends the signature first, with [`append_signature`], and
/// then the chains and the CRLs that the signature carries.
///
/// # Errors
///
/// [`Error::InvalidFormat`] in these conditions. The function then leaves
/// `dict` unchanged.
///
/// - `dict` is not an array. The message is
///   `detached metadata must be an a{sv} dict`.
/// - The existing value of a key is not a variant that holds an `aaay`
///   (chains) or an `aay` (CRLs). The message is
///   `detached-metadata value '<key>' is not of type <type>`.
/// - After the append, the array holds more than [`MAX_X509_CHAINS`] chains
///   or more than [`MAX_X509_CRLS`] CRLs. The message is
///   `detached-metadata value '<key>' would hold <n> elements, more than
///   <limit>`.
///
/// # Examples
///
/// ```
/// use ostrya_core::Value;
/// use ostrya_sign::{X509_CHAINS_KEY, X509Attachments, append_signature, append_x509};
///
/// let chain = vec![b"leaf DER".to_vec(), b"intermediate DER".to_vec()];
/// let attachments = X509Attachments::new(vec![chain], Vec::new())?;
/// let mut dict = Value::Array(Vec::new());
/// append_signature(&mut dict, "ostree.sign.spki", b"one".to_vec())?;
/// append_x509(&mut dict, &attachments)?;
/// // A second append of the same chain adds nothing.
/// append_signature(&mut dict, "ostree.sign.spki", b"two".to_vec())?;
/// append_x509(&mut dict, &attachments)?;
///
/// let (ty, chains) = dict.dict_get(X509_CHAINS_KEY).unwrap().as_variant().unwrap();
/// assert_eq!(ty.signature(), "aaay");
/// assert_eq!(chains.as_array().unwrap().len(), 1);
/// # Ok::<(), ostrya_sign::Error>(())
/// ```
pub fn append_x509(dict: &mut Value, attachments: &X509Attachments) -> Result<()> {
    let Value::Array(entries) = dict else {
        return Err(Error::InvalidFormat(
            "detached metadata must be an a{sv} dict".into(),
        ));
    };
    // Each key is checked before either key changes, so a refusal leaves the
    // dict unchanged.
    let chains = added_elements(
        entries,
        X509_CHAINS_KEY,
        CHAINS_SIGNATURE,
        &attachments.chains,
        MAX_X509_CHAINS,
        |held, chain| {
            held.as_array().is_some_and(|certificates| {
                certificates.len() == chain.len()
                    && certificates
                        .iter()
                        .zip(chain)
                        .all(|(held, der)| held.as_bytes() == Some(der.as_slice()))
            })
        },
        |chain| Value::Array(chain.iter().cloned().map(Value::Bytes).collect()),
    )?;
    let crls = added_elements(
        entries,
        X509_CRLS_KEY,
        CRLS_SIGNATURE,
        &attachments.crls,
        MAX_X509_CRLS,
        |held, crl| held.as_bytes() == Some(crl.as_slice()),
        |crl| Value::Bytes(crl.clone()),
    )?;
    for (key, signature, added) in [
        (X509_CHAINS_KEY, CHAINS_SIGNATURE, chains),
        (X509_CRLS_KEY, CRLS_SIGNATURE, crls),
    ] {
        if let Some(added) = added {
            extend_list(entries, key, signature, added)?;
        }
    }
    Ok(())
}

/// Returns each element of `fresh` that the list under `key` in `entries`
/// does not hold, as a value, or `None` if `fresh` is empty.
///
/// `same` tells if an element of the list is equal to an element of
/// `fresh`, and `value` gives the value of an element of `fresh`. The
/// existing value must be a variant of type `signature`, and the list with
/// the new elements holds at most `limit` elements. The call copies no
/// element of the list.
fn added_elements<T>(
    entries: &[Value],
    key: &str,
    signature: &str,
    fresh: &[T],
    limit: usize,
    same: impl Fn(&Value, &T) -> bool,
    value: impl Fn(&T) -> Value,
) -> Result<Option<Vec<Value>>> {
    if fresh.is_empty() {
        return Ok(None);
    }
    let held: &[Value] = match first_value(entries, key) {
        Some(Value::Variant(inner))
            if inner.0.signature() == signature && well_formed(&inner.1, signature) =>
        {
            inner.1.as_array().unwrap_or_default()
        }
        Some(_) => {
            return Err(Error::InvalidFormat(format!(
                "detached-metadata value '{key}' is not of type {signature}"
            )));
        }
        None => &[],
    };
    let added: Vec<&T> = fresh
        .iter()
        .filter(|element| !held.iter().any(|h| same(h, element)))
        .collect();
    let total = held.len() + added.len();
    if total > limit {
        return Err(Error::InvalidFormat(format!(
            "detached-metadata value '{key}' would hold {total} elements, more than {limit}"
        )));
    }
    Ok(Some(added.into_iter().map(value).collect()))
}

/// Returns `true` if `value` holds the elements of the type `signature`: an
/// array of byte strings for `aay`, and an array of arrays of byte strings
/// for `aaay`.
fn well_formed(value: &Value, signature: &str) -> bool {
    let Some(elements) = value.as_array() else {
        return false;
    };
    let is_blobs = |v: &Value| {
        v.as_array()
            .is_some_and(|blobs| blobs.iter().all(|b| b.as_bytes().is_some()))
    };
    match signature {
        CHAINS_SIGNATURE => elements.iter().all(is_blobs),
        _ => elements.iter().all(|b| b.as_bytes().is_some()),
    }
}

/// Returns the value of the first entry of `entries` whose key is `key`.
fn first_value<'a>(entries: &'a [Value], key: &str) -> Option<&'a Value> {
    entries.iter().find_map(|entry| match entry.as_tuple() {
        Some([k, value]) if k.as_str() == Some(key) => Some(value),
        _ => None,
    })
}

/// Appends `added` to the list under the first entry of `key` in `entries`,
/// or puts it as a variant of type `signature` in a new entry at the end.
///
/// The caller checked that the existing value is a variant of type
/// `signature`.
fn extend_list(
    entries: &mut Vec<Value>,
    key: &str,
    signature: &str,
    added: Vec<Value>,
) -> Result<()> {
    for entry in entries.iter_mut() {
        if let Value::Tuple(fields) = entry
            && let [k, slot] = fields.as_mut_slice()
            && k.as_str() == Some(key)
        {
            if let Value::Variant(inner) = slot
                && let Value::Array(list) = &mut inner.1
            {
                list.extend(added);
                return Ok(());
            }
            return Err(Error::InvalidFormat(format!(
                "detached-metadata value '{key}' is not of type {signature}"
            )));
        }
    }
    let ty = Type::parse(signature).map_err(ostrya_core::Error::from)?;
    entries.push(Value::Tuple(vec![
        Value::Str(key.to_owned()),
        Value::variant(ty, Value::Array(added)),
    ]));
    Ok(())
}

/// Appends a signature to the array of an engine in a detached-metadata dict.
///
/// The function adds `signature` at the end of the array under the key
/// `metadata_key` in `dict`. The other entries of `dict` stay unchanged. This
/// includes the signature arrays of the other engines.
///
/// # Layout
///
/// The dict is an `a{sv}`. It is the detached metadata of a commit (the
/// `.commitmeta` object) or of a summary. Each engine owns one key in the
/// dict. The value of the key is a variant that holds an `aay`, with one `ay`
/// element for each signature.
///
/// The function finds the entry of the engine in this way:
///
/// - It skips each entry that is not a tuple of two elements.
/// - It uses the first entry whose key is equal to `metadata_key`.
/// - It accepts an existing value that is a variant that holds an array, or
///   an array with no variant.
/// - If no entry has the key, it adds a new entry at the end of the dict.
///
/// # Errors
///
/// - [`Error::InvalidFormat`] with the message
///   `detached metadata must be an a{sv} dict` if `dict` is not an array.
/// - [`Error::InvalidFormat`] with the message
///   `detached-metadata signature value is not an array` if the existing
///   value of the engine is not an array.
///
/// # Examples
///
/// ```
/// use ostrya_core::Value;
/// use ostrya_sign::append_signature;
///
/// let mut dict = Value::Array(Vec::new());
/// append_signature(&mut dict, "ostree.sign.dummy", b"one".to_vec())?;
/// append_signature(&mut dict, "ostree.sign.ed25519", b"other".to_vec())?;
/// append_signature(&mut dict, "ostree.sign.dummy", b"two".to_vec())?;
///
/// // The value of each engine is a variant that holds an `aay`.
/// let (ty, blobs) = dict.dict_get("ostree.sign.dummy").unwrap().as_variant().unwrap();
/// assert_eq!(ty.signature(), "aay");
/// let blobs = blobs.as_array().unwrap();
/// assert_eq!(blobs.len(), 2);
/// assert_eq!(blobs[0].as_bytes(), Some(&b"one"[..]));
/// assert_eq!(blobs[1].as_bytes(), Some(&b"two"[..]));
///
/// let (_, blobs) = dict.dict_get("ostree.sign.ed25519").unwrap().as_variant().unwrap();
/// assert_eq!(blobs.as_array().unwrap().len(), 1);
/// # Ok::<(), ostrya_sign::Error>(())
/// ```
pub fn append_signature(dict: &mut Value, metadata_key: &str, signature: Vec<u8>) -> Result<()> {
    let entries = match dict {
        Value::Array(entries) => entries,
        _ => {
            return Err(Error::InvalidFormat(
                "detached metadata must be an a{sv} dict".into(),
            ));
        }
    };
    for entry in entries.iter_mut() {
        if let Value::Tuple(fields) = entry
            && let [key, value] = fields.as_mut_slice()
            && key.as_str() == Some(metadata_key)
        {
            return push_blob(value, signature);
        }
    }
    let array_type = Type::parse(SIGNATURE_ARRAY_SIGNATURE).map_err(ostrya_core::Error::from)?;
    let value = Value::variant(array_type, Value::Array(vec![Value::Bytes(signature)]));
    entries.push(Value::Tuple(vec![
        Value::Str(metadata_key.to_owned()),
        value,
    ]));
    Ok(())
}

/// Pushes a signature blob onto an existing engine value. The value is an `aay`
/// in the variant of the `a{sv}`, or an array with no variant.
fn push_blob(value: &mut Value, signature: Vec<u8>) -> Result<()> {
    let array = match value {
        Value::Variant(inner) => &mut inner.1,
        other => other,
    };
    match array {
        Value::Array(blobs) => {
            blobs.push(Value::Bytes(signature));
            Ok(())
        }
        _ => Err(Error::InvalidFormat(
            "detached-metadata signature value is not an array".into(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The blobs stored under `key` in the dict, read through the variant.
    fn blobs(dict: &Value, key: &str) -> Vec<Vec<u8>> {
        let (ty, inner) = dict.dict_get(key).unwrap().as_variant().unwrap();
        assert_eq!(ty.signature(), SIGNATURE_ARRAY_SIGNATURE);
        inner
            .as_array()
            .unwrap()
            .iter()
            .map(|blob| blob.as_bytes().unwrap().to_vec())
            .collect()
    }

    #[test]
    fn a_new_engine_entry_is_an_aay_variant() {
        let mut dict = Value::Array(Vec::new());
        append_signature(&mut dict, "ostree.sign.dummy", b"one".to_vec()).unwrap();
        assert_eq!(blobs(&dict, "ostree.sign.dummy"), [b"one".to_vec()]);
    }

    #[test]
    fn an_existing_entry_is_appended_and_other_engines_kept() {
        let mut dict = Value::Array(Vec::new());
        append_signature(&mut dict, "ostree.sign.dummy", b"one".to_vec()).unwrap();
        append_signature(&mut dict, "ostree.sign.ed25519", b"other".to_vec()).unwrap();
        append_signature(&mut dict, "ostree.sign.dummy", b"two".to_vec()).unwrap();
        assert_eq!(
            blobs(&dict, "ostree.sign.dummy"),
            [b"one".to_vec(), b"two".to_vec()]
        );
        assert_eq!(blobs(&dict, "ostree.sign.ed25519"), [b"other".to_vec()]);
        let keys: Vec<&str> = dict
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry.as_tuple().unwrap()[0].as_str().unwrap())
            .collect();
        assert_eq!(keys, ["ostree.sign.dummy", "ostree.sign.ed25519"]);
    }

    #[test]
    fn a_dict_of_another_shape_is_refused() {
        let mut dict = Value::Str("not a dict".into());
        let err = append_signature(&mut dict, "ostree.sign.dummy", b"one".to_vec()).unwrap_err();
        assert!(matches!(err, Error::InvalidFormat(_)), "{err}");
    }

    /// The chains under the key of the chains, each as its certificates.
    fn chains(dict: &Value) -> Vec<Vec<Vec<u8>>> {
        let (ty, inner) = dict
            .dict_get(X509_CHAINS_KEY)
            .unwrap()
            .as_variant()
            .unwrap();
        assert_eq!(ty.signature(), "aaay");
        inner
            .as_array()
            .unwrap()
            .iter()
            .map(|chain| {
                chain
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|c| c.as_bytes().unwrap().to_vec())
                    .collect()
            })
            .collect()
    }

    /// The CRLs under the key of the CRLs.
    fn crls(dict: &Value) -> Vec<Vec<u8>> {
        let (ty, inner) = dict.dict_get(X509_CRLS_KEY).unwrap().as_variant().unwrap();
        assert_eq!(ty.signature(), "aay");
        inner
            .as_array()
            .unwrap()
            .iter()
            .map(|crl| crl.as_bytes().unwrap().to_vec())
            .collect()
    }

    /// The keys of a dict, in order.
    fn keys(dict: &Value) -> Vec<&str> {
        dict.as_array()
            .unwrap()
            .iter()
            .map(|entry| entry.as_tuple().unwrap()[0].as_str().unwrap())
            .collect()
    }

    /// A chain of the certificates `names`.
    fn chain(names: &[&str]) -> Vec<Vec<u8>> {
        names.iter().map(|n| n.as_bytes().to_vec()).collect()
    }

    fn attachments(chains: &[&[&str]], crls: &[&str]) -> X509Attachments {
        X509Attachments::new(
            chains.iter().map(|c| chain(c)).collect(),
            crls.iter().map(|c| c.as_bytes().to_vec()).collect(),
        )
        .unwrap()
    }

    #[test]
    fn the_chains_are_an_aaay_and_the_crls_an_aay_after_the_signature() {
        let mut dict = Value::Array(Vec::new());
        append_signature(&mut dict, "ostree.sign.spki", b"sig".to_vec()).unwrap();
        append_x509(&mut dict, &attachments(&[&["leaf", "ca"]], &["crl"])).unwrap();
        assert_eq!(chains(&dict), [chain(&["leaf", "ca"])]);
        assert_eq!(crls(&dict), [b"crl".to_vec()]);
        assert_eq!(
            keys(&dict),
            ["ostree.sign.spki", X509_CHAINS_KEY, X509_CRLS_KEY]
        );
    }

    #[test]
    fn a_second_append_of_the_same_chain_and_crl_adds_nothing() {
        let mut dict = Value::Array(Vec::new());
        let one = attachments(&[&["leaf", "ca"]], &["crl"]);
        append_x509(&mut dict, &one).unwrap();
        let before = dict.clone();
        append_x509(&mut dict, &one).unwrap();
        assert_eq!(dict, before);
    }

    #[test]
    fn a_different_chain_is_appended_in_order_and_other_entries_stay() {
        let mut dict = Value::Array(Vec::new());
        append_x509(&mut dict, &attachments(&[&["leaf", "ca"]], &[])).unwrap();
        append_signature(&mut dict, "ostree.sign.ed25519", b"e".to_vec()).unwrap();
        // A prefix and a superset of a chain are other chains.
        append_x509(
            &mut dict,
            &attachments(
                &[&["leaf"], &["leaf", "ca", "root"], &["leaf", "ca"]],
                &["c"],
            ),
        )
        .unwrap();
        assert_eq!(
            chains(&dict),
            [
                chain(&["leaf", "ca"]),
                chain(&["leaf"]),
                chain(&["leaf", "ca", "root"])
            ]
        );
        assert_eq!(blobs(&dict, "ostree.sign.ed25519"), [b"e".to_vec()]);
        assert_eq!(
            keys(&dict),
            [X509_CHAINS_KEY, "ostree.sign.ed25519", X509_CRLS_KEY]
        );
    }

    #[test]
    fn the_attachments_drop_their_own_duplicates() {
        let one = attachments(&[&["a"], &["b"], &["a"]], &["x", "y", "x"]);
        assert_eq!(one.chains(), [chain(&["a"]), chain(&["b"])]);
        assert_eq!(one.crls(), [b"x".to_vec(), b"y".to_vec()]);
        assert!(!one.is_empty());
        assert!(X509Attachments::default().is_empty());
    }

    #[test]
    fn empty_attachments_touch_no_key() {
        let mut dict = Value::Array(vec![Value::Tuple(vec![
            Value::Str(X509_CHAINS_KEY.into()),
            Value::variant(Type::parse("s").unwrap(), Value::Str("x".into())),
        ])]);
        let before = dict.clone();
        append_x509(&mut dict, &X509Attachments::default()).unwrap();
        assert_eq!(dict, before);
        append_x509(&mut dict, &attachments(&[], &["crl"])).unwrap();
        assert_eq!(crls(&dict), [b"crl".to_vec()]);
    }

    #[test]
    fn an_existing_value_of_another_type_is_refused_and_nothing_changes() {
        for (key, ty, value) in [
            (
                X509_CHAINS_KEY,
                "aay",
                Value::Array(vec![Value::Bytes(b"a".to_vec())]),
            ),
            (X509_CRLS_KEY, "aaay", Value::Array(Vec::new())),
            (X509_CRLS_KEY, "s", Value::Str("x".into())),
        ] {
            let mut dict = Value::Array(vec![Value::Tuple(vec![
                Value::Str(key.into()),
                Value::variant(Type::parse(ty).unwrap(), value),
            ])]);
            let before = dict.clone();
            let err = append_x509(&mut dict, &attachments(&[&["leaf"]], &["crl"])).unwrap_err();
            assert!(matches!(err, Error::InvalidFormat(_)), "{err}");
            assert_eq!(dict, before, "{key} {ty}");
        }
        // An array with no variant is refused too.
        let mut dict = Value::Array(vec![Value::Tuple(vec![
            Value::Str(X509_CRLS_KEY.into()),
            Value::Array(Vec::new()),
        ])]);
        let err = append_x509(&mut dict, &attachments(&[], &["crl"])).unwrap_err();
        assert_eq!(
            err.to_string(),
            "invalid format: detached-metadata value 'ostrya.x509.crls' is not of type aay"
        );
        let mut dict = Value::Str("not a dict".into());
        assert!(matches!(
            append_x509(&mut dict, &attachments(&[], &["crl"])),
            Err(Error::InvalidFormat(_))
        ));
    }

    #[test]
    fn the_limits_are_refused() {
        let names: Vec<String> = (0..=MAX_X509_CHAINS).map(|i| i.to_string()).collect();
        let many: Vec<Vec<Vec<u8>>> = names.iter().map(|n| vec![n.as_bytes().to_vec()]).collect();
        let err = X509Attachments::new(many.clone(), Vec::new()).unwrap_err();
        assert_eq!(
            err.to_string(),
            "signature: x509 chains: more than 16 different chains"
        );
        let crl_list: Vec<Vec<u8>> = many.iter().map(|c| c[0].clone()).collect();
        let err = X509Attachments::new(Vec::new(), crl_list).unwrap_err();
        assert_eq!(
            err.to_string(),
            "signature: x509 CRLs: more than 16 different CRLs"
        );
        let long = vec![b"c".to_vec(); MAX_X509_CHAIN_CERTIFICATES + 1];
        let err = X509Attachments::new(vec![long], Vec::new()).unwrap_err();
        assert_eq!(
            err.to_string(),
            "signature: x509 chain 1: the chain holds 9 certificates, more than 8"
        );
        let big = vec![0; MAX_X509_CERTIFICATE + 1];
        let err = X509Attachments::new(vec![vec![b"a".to_vec(), big]], Vec::new()).unwrap_err();
        assert_eq!(
            err.to_string(),
            "signature: x509 chain 1: certificate 2 is larger than 65536 bytes"
        );
        let err = X509Attachments::new(vec![Vec::new()], Vec::new()).unwrap_err();
        assert_eq!(
            err.to_string(),
            "signature: x509 chain 1: the chain holds no certificate"
        );
        let err = X509Attachments::new(Vec::new(), vec![vec![0; MAX_X509_CRL + 1]]).unwrap_err();
        assert_eq!(
            err.to_string(),
            "signature: x509 CRL 1: the CRL is larger than 1048576 bytes"
        );
        // 16 chains in the dict, and a 17th that is new: the dict is refused.
        let mut dict = Value::Array(Vec::new());
        let sixteen = X509Attachments::new(many[..16].to_vec(), Vec::new()).unwrap();
        append_x509(&mut dict, &sixteen).unwrap();
        append_x509(&mut dict, &sixteen).unwrap();
        let before = dict.clone();
        let one = X509Attachments::new(many[16..].to_vec(), vec![b"c".to_vec()]).unwrap();
        let err = append_x509(&mut dict, &one).unwrap_err();
        assert_eq!(
            err.to_string(),
            "invalid format: detached-metadata value 'ostrya.x509.chains' would hold 17 \
             elements, more than 16"
        );
        assert_eq!(dict, before);
    }

    #[test]
    fn an_engine_value_that_is_not_an_array_is_refused() {
        let mut dict = Value::Array(vec![Value::Tuple(vec![
            Value::Str("ostree.sign.dummy".into()),
            Value::variant(Type::parse("s").unwrap(), Value::Str("x".into())),
        ])]);
        let err = append_signature(&mut dict, "ostree.sign.dummy", b"one".to_vec()).unwrap_err();
        assert!(matches!(err, Error::InvalidFormat(_)), "{err}");
    }
}
