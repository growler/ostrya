//! The parser of an OCI image configuration, and the writer of the commit that
//! holds one.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::marker::PhantomData;

use serde::Deserialize;
use serde::de::value::{MapAccessDeserializer, StrDeserializer};
use serde::de::{self, DeserializeSeed, Deserializer, IgnoredAny, MapAccess, Visitor};

use ostrya_core::Checksum;

use crate::error::{Error, Result};
use crate::transaction::Transaction;
use crate::write::FileMeta;

/// The name of the attachment that names the OCI config commit of a commit.
pub const OCI_CONFIG_RELATION: &str = "oci/config";

/// The maximum size of an OCI image configuration, 1 MiB.
pub const MAX_OCI_CONFIG_SIZE: usize = 1_048_576;

/// The name of the file in the root directory of the OCI config commit.
const CONFIG_FILE: &str = "oci.json";

/// The subject of the OCI config commit.
const CONFIG_SUBJECT: &str = "oci config";

/// The permission bits of the file of the OCI config commit.
const CONFIG_PERM: u32 = 0o644;

/// The fields of an OCI image configuration that start a container.
///
/// [`OciConfig::parse`] reads them from the JSON text. An optional field that
/// is absent or null gives an empty value.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct OciConfig {
    /// The CPU architecture, `architecture`.
    pub architecture: String,
    /// The operating system, `os`.
    pub os: String,
    /// The user of the process, `User`.
    pub user: String,
    /// The working directory of the process, `WorkingDir`.
    pub working_dir: String,
    /// The signal that stops the container, `StopSignal`.
    pub stop_signal: String,
    /// The environment, `Env`. Each entry has the form `NAME=VALUE`. The
    /// entries keep their order, and a name can occur more than once.
    pub env: Vec<String>,
    /// The first arguments of the command, `Entrypoint`.
    pub entrypoint: Vec<String>,
    /// The arguments after the entrypoint, `Cmd`.
    pub cmd: Vec<String>,
    /// The labels, `Labels`.
    pub labels: BTreeMap<String, String>,
    /// The absolute paths of the volumes, the keys of `Volumes`.
    pub volumes: BTreeSet<String>,
    /// The exposed ports, the keys of `ExposedPorts`.
    pub exposed_ports: BTreeSet<String>,
}

impl OciConfig {
    /// Parses the JSON text of an OCI image configuration.
    ///
    /// The text is one JSON object in UTF-8 of at most
    /// [`MAX_OCI_CONFIG_SIZE`] bytes, with these rules:
    ///
    /// - `architecture` and `os` are strings. The parser does not compare them
    ///   with the platform of the host.
    /// - `rootfs` is an object. Its `type` is `layers`, and its `diff_ids` is an
    ///   array of strings.
    /// - `os.features` is absent, null, or an empty array.
    /// - `config` is absent, null, or an object. Its fields `User`,
    ///   `WorkingDir`, and `StopSignal` are strings, and `Env`, `Entrypoint`,
    ///   and `Cmd` are arrays of strings. `Labels` is an object with string
    ///   values, and `Volumes` and `ExposedPorts` are objects with object
    ///   values. Each of these fields can be absent or null.
    /// - An `Env` entry has a name that is not empty, then a `=`. A label key is
    ///   not empty and has no `=`. A volume path is absolute and has no `:`.
    /// - `Healthcheck`, `Memory`, `MemorySwap`, and `CpuShares` are absent or
    ///   null. `ArgsEscaped` is absent, null, or `false`.
    /// - Each of these fields occurs at most one time. For a repeated key in
    ///   `Labels`, `Volumes`, or `ExposedPorts`, the last value applies.
    ///
    /// The parser ignores each other field. It compares the field names with
    /// regard to case, so `user` is not the field `User`. A string can contain
    /// the character NUL, which an argument of a process cannot contain.
    ///
    /// A lone surrogate escape, for example `\ud800`, is accepted in the value
    /// of an ignored field. It is refused in a string that the parser reads and
    /// in a field name of an object that the parser reads, also if the parser
    /// ignores the field. The value of a volume or of a port is such an object.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidOciConfig`] if the text does not obey a rule. The error
    /// names the defect, and the path of the field if the defect is in a field.
    /// It can contain the refused value.
    ///
    /// # Examples
    /// ```
    /// let config = ostrya::OciConfig::parse(
    ///     br#"{
    ///       "architecture": "amd64",
    ///       "os": "linux",
    ///       "rootfs": {"type": "layers", "diff_ids": []},
    ///       "config": {"Entrypoint": ["/usr/bin/busybox"], "Cmd": ["echo", "ready"]}
    ///     }"#,
    /// )?;
    /// assert_eq!(config.entrypoint, ["/usr/bin/busybox"]);
    /// assert_eq!(config.cmd, ["echo", "ready"]);
    /// # Ok::<(), ostrya::Error>(())
    /// ```
    pub fn parse(bytes: &[u8]) -> Result<OciConfig> {
        let invalid = Error::InvalidOciConfig;
        if bytes.len() > MAX_OCI_CONFIG_SIZE {
            return Err(invalid(format!(
                "the size is more than {MAX_OCI_CONFIG_SIZE} bytes"
            )));
        }
        // serde_json does not check the UTF-8 of a string that it ignores.
        let text = std::str::from_utf8(bytes).map_err(|e| invalid(e.to_string()))?;
        let Object(image) =
            serde_json::from_str::<Object<RawImage>>(text).map_err(|e| invalid(e.to_string()))?;
        image.check().map_err(invalid)
    }
}

/// Methods that write the OCI config commit.
impl Transaction {
    /// Stages the OCI config commit of the JSON text `bytes`, and returns its
    /// checksum.
    ///
    /// The call checks the text with [`OciConfig::parse`] before it stages an
    /// object. It stores the text as given, with its whitespace and the fields
    /// that the parser ignores.
    ///
    /// The commit has a fixed shape:
    ///
    /// - The root directory is `0:0` with the mode `040755` and no xattrs.
    /// - The root directory holds the file `oci.json` alone. The file is the
    ///   text, `0:0` with the mode `0100644` and no xattrs.
    /// - The commit has the subject `oci config`, an empty body, the timestamp
    ///   0, no parent, no metadata key, and no related entry. It has no
    ///   `ostree.sizes` key, also if the transaction generates the sizes.
    ///
    /// So the same text gives the same commit in each repository mode. A
    /// change of the whitespace gives another commit.
    ///
    /// The OCI config commit does not name the commit of the container. The
    /// caller names it from that commit as the attachment
    /// [`OCI_CONFIG_RELATION`].
    ///
    /// In a `bare` repository, the file object has the owner `0:0` on disk. If
    /// the repository does not hold the file object, the call sets this owner,
    /// and fails if the process cannot set it. For a user who is not root, the
    /// error is `EPERM`.
    ///
    /// If the repository already holds the commit and marks it partial, the
    /// call does not remove the partial marker.
    ///
    /// # Errors
    ///
    /// - [`Error::InvalidOciConfig`] if [`OciConfig::parse`] refuses the text.
    ///   The call then stages no object.
    /// - The errors of
    ///   [`write_regfile_inline`](Transaction::write_regfile_inline), of
    ///   [`write_dirmeta`](Transaction::write_dirmeta), and of
    ///   [`write_metadata`](Transaction::write_metadata). The transaction can
    ///   then hold staged objects of the commit.
    ///
    /// # Examples
    ///
    /// The commit of the tree `root` names the OCI config commit:
    ///
    /// ```no_run
    /// use ostrya::{Checksum, CommitOptions, OCI_CONFIG_RELATION, RepoTree, Transaction};
    ///
    /// async fn commit_container(
    ///     txn: &Transaction,
    ///     root: &RepoTree,
    ///     json: &[u8],
    /// ) -> ostrya::Result<Checksum> {
    ///     let config = txn.write_oci_config_commit(json).await?;
    ///     let opts = CommitOptions {
    ///         attachments: vec![(OCI_CONFIG_RELATION.to_owned(), config)],
    ///         ..CommitOptions::default()
    ///     };
    ///     txn.write_commit(opts, root).await
    /// }
    /// ```
    pub async fn write_oci_config_commit(&self, bytes: &[u8]) -> Result<Checksum> {
        OciConfig::parse(bytes)?;
        let meta = FileMeta::regular(0, 0, CONFIG_PERM);
        let file = self.write_regfile_inline(None, &meta, bytes).await?;
        self.stage_single_file_commit(CONFIG_FILE, file, CONFIG_SUBJECT)
            .await
    }
}

/// The checked fields of the top level.
#[derive(Deserialize)]
struct RawImage {
    architecture: String,
    os: String,
    #[serde(rename = "os.features")]
    os_features: Option<Vec<IgnoredAny>>,
    rootfs: Object<RawRootfs>,
    config: Option<Object<RawConfig>>,
}

/// The checked fields of `rootfs`.
#[derive(Deserialize)]
struct RawRootfs {
    #[serde(rename = "type")]
    kind: String,
    #[serde(rename = "diff_ids")]
    _diff_ids: Vec<String>,
}

/// The checked fields of `config`.
#[derive(Default, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct RawConfig {
    user: Option<String>,
    working_dir: Option<String>,
    stop_signal: Option<String>,
    env: Option<Vec<String>>,
    entrypoint: Option<Vec<String>>,
    cmd: Option<Vec<String>>,
    labels: Option<Object<BTreeMap<String, String>>>,
    volumes: Option<Object<BTreeMap<String, Object<IgnoredAny>>>>,
    exposed_ports: Option<Object<BTreeMap<String, Object<IgnoredAny>>>>,
    args_escaped: Option<bool>,
    healthcheck: Option<IgnoredAny>,
    memory: Option<IgnoredAny>,
    memory_swap: Option<IgnoredAny>,
    cpu_shares: Option<IgnoredAny>,
}

impl RawImage {
    /// Checks the values that the types do not check. The error is the text
    /// that names the defect.
    fn check(self) -> std::result::Result<OciConfig, String> {
        let kind = self.rootfs.0.kind;
        if kind != "layers" {
            return Err(format!("rootfs: type: {kind:?} is not \"layers\""));
        }
        if self
            .os_features
            .is_some_and(|features| !features.is_empty())
        {
            return Err("os.features: the array is not empty".into());
        }
        let config = self.config.unwrap_or_default().0;
        for (field, set) in [
            ("ArgsEscaped", config.args_escaped == Some(true)),
            ("Healthcheck", config.healthcheck.is_some()),
            ("Memory", config.memory.is_some()),
            ("MemorySwap", config.memory_swap.is_some()),
            ("CpuShares", config.cpu_shares.is_some()),
        ] {
            if set {
                return Err(format!("config: {field}: the field is not supported"));
            }
        }
        let env = config.env.unwrap_or_default();
        if let Some(entry) = env.iter().find(|e| matches!(e.find('='), None | Some(0))) {
            return Err(format!("config: Env: {entry:?} does not start with NAME="));
        }
        let labels = config.labels.unwrap_or_default().0;
        if let Some(key) = labels.keys().find(|k| k.is_empty() || k.contains('=')) {
            return Err(format!(
                "config: Labels: the key {key:?} is empty or has a ="
            ));
        }
        let volumes = keys(config.volumes);
        if let Some(path) = volumes
            .iter()
            .find(|p| !p.starts_with('/') || p.contains(':'))
        {
            return Err(format!(
                "config: Volumes: the path {path:?} is not absolute or has a :"
            ));
        }
        Ok(OciConfig {
            architecture: self.architecture,
            os: self.os,
            user: config.user.unwrap_or_default(),
            working_dir: config.working_dir.unwrap_or_default(),
            stop_signal: config.stop_signal.unwrap_or_default(),
            env,
            entrypoint: config.entrypoint.unwrap_or_default(),
            cmd: config.cmd.unwrap_or_default(),
            labels,
            volumes,
            exposed_ports: keys(config.exposed_ports),
        })
    }
}

/// The keys of an optional map.
fn keys<V>(map: Option<Object<BTreeMap<String, V>>>) -> BTreeSet<String> {
    map.unwrap_or_default().0.into_keys().collect()
}

/// A `T` from a JSON object. A derived struct also reads a JSON array, and
/// this type refuses it.
#[derive(Default)]
struct Object<T>(T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Object<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct ObjectVisitor<T>(PhantomData<T>);

        impl<'de, T: Deserialize<'de>> Visitor<'de> for ObjectVisitor<T> {
            type Value = Object<T>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an object")
            }

            fn visit_map<A: MapAccess<'de>>(
                self,
                map: A,
            ) -> std::result::Result<Object<T>, A::Error> {
                let key = String::new();
                T::deserialize(MapAccessDeserializer::new(Named { map, key })).map(Object)
            }
        }

        deserializer.deserialize_map(ObjectVisitor(PhantomData))
    }
}

/// The entries of a JSON object, with the key in front of the error of its
/// value.
struct Named<A> {
    map: A,
    key: String,
}

impl<'de, A: MapAccess<'de>> MapAccess<'de> for Named<A> {
    type Error = A::Error;

    fn next_key_seed<K: DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> std::result::Result<Option<K::Value>, A::Error> {
        let Some(key) = self.map.next_key()? else {
            return Ok(None);
        };
        self.key = key;
        seed.deserialize(StrDeserializer::new(&self.key)).map(Some)
    }

    fn next_value_seed<V: DeserializeSeed<'de>>(
        &mut self,
        seed: V,
    ) -> std::result::Result<V::Value, A::Error> {
        self.map
            .next_value_seed(seed)
            .map_err(|e| de::Error::custom(format_args!("{}: {e}", self.key.escape_debug())))
    }
}

/// The future of the writer is `Send`, so a caller can spawn it.
const _: () = {
    fn assert_send<T: Send>(_: &T) {}
    let _ = |txn: &Transaction, bytes: &[u8]| assert_send(&txn.write_oci_config_commit(bytes));
};

#[cfg(test)]
mod tests {
    use super::*;

    const ROOTFS: &str = r#""rootfs":{"type":"layers","diff_ids":[]}"#;
    const MINIMAL: &str =
        r#"{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":[]}}"#;

    /// An image with the fields `fields` after the required ones.
    fn image(fields: &str) -> String {
        format!(r#"{{"architecture":"amd64","os":"linux",{ROOTFS},{fields}}}"#)
    }

    /// An image with the fields `fields` in `config`.
    fn config(fields: &str) -> String {
        image(&format!(r#""config":{{{fields}}}"#))
    }

    fn accept(text: &str) -> OciConfig {
        OciConfig::parse(text.as_bytes()).unwrap_or_else(|e| panic!("{text}: {e}"))
    }

    /// Checks that the parser refuses `bytes` with a text that contains
    /// `want`.
    fn refuse(bytes: impl AsRef<[u8]>, want: &str) {
        let bytes = bytes.as_ref();
        let text = String::from_utf8_lossy(&bytes[..bytes.len().min(200)]);
        match OciConfig::parse(bytes) {
            Err(Error::InvalidOciConfig(e)) => assert!(e.contains(want), "{text}: {e}"),
            other => panic!("{text}: {other:?}"),
        }
    }

    #[test]
    fn a_minimal_image_has_empty_defaults() {
        let parsed = accept(MINIMAL);
        assert_eq!((&*parsed.architecture, &*parsed.os), ("amd64", "linux"));
        assert_eq!(
            parsed,
            OciConfig {
                architecture: "amd64".into(),
                os: "linux".into(),
                user: String::new(),
                working_dir: String::new(),
                stop_signal: String::new(),
                env: vec![],
                entrypoint: vec![],
                cmd: vec![],
                labels: BTreeMap::new(),
                volumes: BTreeSet::new(),
                exposed_ports: BTreeSet::new(),
            }
        );
        // An absent, a null, and an empty `config`, and a null of each
        // optional field, give the same value.
        for text in [
            image(r#""config":null,"os.features":null"#),
            image(r#""config":{},"os.features":[]"#),
            config(
                r#""User":null,"WorkingDir":null,"StopSignal":null,"Env":null,"Entrypoint":null,
                "Cmd":null,"Labels":null,"Volumes":null,"ExposedPorts":null,"ArgsEscaped":null,
                "Healthcheck":null,"Memory":null,"MemorySwap":null,"CpuShares":null"#,
            ),
            config(r#""ArgsEscaped":false"#),
        ] {
            assert_eq!(accept(&text), parsed, "{text}");
        }
    }

    #[test]
    fn each_field_gives_its_value() {
        let parsed = accept(
            r#"{
              "architecture": "arm64",
              "os": "plan9",
              "rootfs": {"type": "layers", "diff_ids": ["sha256:00", "sha256:01"]},
              "config": {
                "User": "1000:100", "WorkingDir": "/srv", "StopSignal": "SIGINT",
                "Env": ["B=1", "A=", "B=x=y"],
                "Entrypoint": ["/usr/bin/busybox", ""], "Cmd": ["echo", "", "\u0000\ud83d\ude00"],
                "Labels": {"b": "2", "é": "3", "a": ""},
                "Volumes": {"/var/b": {}, "/var/a": {"x": [{"\ud800": 1}], "x": null}},
                "ExposedPorts": {"80/tcp": {}, "443": {"y": 1}}
              }
            }"#,
        );
        assert_eq!(parsed.architecture, "arm64");
        assert_eq!(parsed.os, "plan9");
        assert_eq!(parsed.user, "1000:100");
        assert_eq!(parsed.working_dir, "/srv");
        assert_eq!(parsed.stop_signal, "SIGINT");
        assert_eq!(parsed.env, ["B=1", "A=", "B=x=y"]);
        assert_eq!(parsed.entrypoint, ["/usr/bin/busybox", ""]);
        assert_eq!(parsed.cmd, ["echo", "", "\0\u{1f600}"]);
        // The maps iterate in byte order.
        let labels: Vec<_> = parsed.labels.into_iter().collect();
        assert_eq!(
            labels,
            [("a", ""), ("b", "2"), ("é", "3")].map(|(k, v)| (k.to_string(), v.to_string()))
        );
        assert_eq!(Vec::from_iter(parsed.volumes), ["/var/a", "/var/b"]);
        assert_eq!(Vec::from_iter(parsed.exposed_ports), ["443", "80/tcp"]);
    }

    #[test]
    fn the_size_limit_is_inclusive() {
        assert_eq!(MAX_OCI_CONFIG_SIZE, 1_048_576);
        let mut text = MINIMAL.to_string() + &" ".repeat(MAX_OCI_CONFIG_SIZE - MINIMAL.len());
        assert_eq!(text.len(), MAX_OCI_CONFIG_SIZE);
        accept(&text);
        text.push(' ');
        refuse(text, "more than 1048576 bytes");
    }

    #[test]
    fn text_that_is_not_one_json_object_is_refused() {
        for (text, want) in [
            ("", "EOF"),
            (&MINIMAL[..MINIMAL.len() - 1], "EOF"),
            ("null", "expected an object"),
            ("7", "expected an object"),
            (r#""x""#, "expected an object"),
            ("[]", "expected an object"),
            (&format!("\u{feff}{MINIMAL}"), "expected value"),
            (&format!("{MINIMAL}{{}}"), "trailing characters"),
            (&format!("{MINIMAL} x"), "trailing characters"),
            (&image(r#""x":[1,]"#), "x: expected value"),
        ] {
            refuse(text, want);
        }
        // Invalid UTF-8 in a field that the parser reads, and in one that it
        // ignores.
        for text in [config(r#""User":"~""#), image(r#""x":"~""#)] {
            let bytes = text.bytes().map(|b| if b == b'~' { 0xff } else { b });
            refuse(bytes.collect::<Vec<_>>(), "invalid utf-8");
        }
    }

    #[test]
    fn an_array_in_place_of_an_object_is_refused() {
        let rootfs = r#"{"type":"layers","diff_ids":[]}"#;
        // Each array has the fields of its struct in order.
        refuse(
            format!(r#"["amd64","linux",null,{rootfs},null]"#),
            "invalid type: sequence, expected an object",
        );
        refuse(
            r#"{"architecture":"amd64","os":"linux","rootfs":["layers",[]]}"#,
            "rootfs: invalid type: sequence, expected an object",
        );
        refuse(
            image(&format!(r#""config":[{}]"#, ["null"; 14].join(","))),
            "config: invalid type: sequence, expected an object",
        );
        for field in ["Labels", "Volumes", "ExposedPorts"] {
            refuse(
                config(&format!(r#""{field}":[]"#)),
                &format!("config: {field}: invalid type: sequence, expected an object"),
            );
        }
    }

    #[test]
    fn a_required_field_must_have_its_type() {
        let parts = [
            ("architecture", r#""architecture":"a""#),
            ("os", r#""os":"b""#),
            ("rootfs", ROOTFS),
        ];
        for (name, _) in parts {
            let rest: Vec<_> = parts.iter().filter(|p| p.0 != name).map(|p| p.1).collect();
            let rest = rest.join(",");
            refuse(format!("{{{rest}}}"), &format!("missing field `{name}`"));
            for value in ["null", "1", "[]"] {
                refuse(
                    format!(r#"{{"{name}":{value},{rest}}}"#),
                    &format!("{name}: invalid type"),
                );
            }
        }
        for (rootfs, want) in [
            (r#""diff_ids":[]"#, "missing field `type`"),
            (r#""type":"layers""#, "missing field `diff_ids`"),
            (r#""type":null,"diff_ids":[]"#, "type: invalid type"),
            (
                r#""type":"layers","diff_ids":null"#,
                "diff_ids: invalid type",
            ),
            (r#""type":"layers","diff_ids":{}"#, "diff_ids: invalid type"),
            (
                r#""type":"layers","diff_ids":["a",1]"#,
                "diff_ids: invalid type",
            ),
            (
                r#""type":"Layers","diff_ids":[]"#,
                r#"type: "Layers" is not "layers""#,
            ),
        ] {
            refuse(
                format!(r#"{{"architecture":"a","os":"b","rootfs":{{{rootfs}}}}}"#),
                &format!("rootfs: {want}"),
            );
        }
        // An empty string is a string.
        accept(&MINIMAL.replace("amd64", "").replace("linux", ""));
    }

    #[test]
    fn a_wrong_type_of_an_optional_field_is_refused() {
        for (field, values) in [
            ("User", &["1", "[]"][..]),
            ("WorkingDir", &["false", "{}"]),
            ("StopSignal", &["15"]),
            ("Env", &[r#""A=1""#, "{}", "[null]", "[1]"]),
            ("Entrypoint", &[r#""sh""#, "{}", "[null]", r#"["a",1]"#]),
            ("Cmd", &[r#""sh""#, "{}", "[null]", "[[]]"]),
            ("Labels", &[r#""a""#]),
            ("Volumes", &["1"]),
            ("ExposedPorts", &["80"]),
            ("ArgsEscaped", &["0", r#""false""#, "{}"]),
        ] {
            for value in values {
                refuse(
                    config(&format!(r#""{field}":{value}"#)),
                    &format!("config: {field}: invalid type"),
                );
            }
        }
        for (field, values, want) in [
            ("Labels", ["null", "[]", "1", "true", "{}"], "a string"),
            ("Volumes", ["null", "[]", "1", "true", r#""""#], "an object"),
            (
                "ExposedPorts",
                ["null", "[]", "1", "true", r#""""#],
                "an object",
            ),
        ] {
            for value in values {
                let text = config(&format!(r#""{field}":{{"/a":{value}}}"#));
                refuse(&text, &format!("config: {field}: /a: invalid type"));
                refuse(&text, &format!("expected {want}"));
            }
        }
        refuse(image(r#""config":"""#), "config: invalid type");
        refuse(image(r#""os.features":{}"#), "os.features: invalid type");
        refuse(
            image(r#""os.features":[1]"#),
            "os.features: the array is not empty",
        );
    }

    #[test]
    fn an_invalid_value_is_refused() {
        for (fields, want) in [
            (
                r#""Env":["A=1","A"]"#,
                r#"Env: "A" does not start with NAME="#,
            ),
            (r#""Env":["=b"]"#, r#"Env: "=b" does not start with NAME="#),
            (r#""Env":[""]"#, r#"Env: "" does not start with NAME="#),
            (
                r#""Labels":{"":"x"}"#,
                r#"Labels: the key "" is empty or has a ="#,
            ),
            (
                r#""Labels":{"a=b":"x"}"#,
                r#"Labels: the key "a=b" is empty or has a ="#,
            ),
            (
                r#""Volumes":{"a":{}}"#,
                r#"Volumes: the path "a" is not absolute or has a :"#,
            ),
            (
                r#""Volumes":{"":{}}"#,
                r#"Volumes: the path "" is not absolute or has a :"#,
            ),
            (
                r#""Volumes":{"/a:b":{}}"#,
                r#"Volumes: the path "/a:b" is not absolute or has a :"#,
            ),
            (
                r#""Volumes":{"\n":{}}"#,
                r#"Volumes: the path "\n" is not absolute or has a :"#,
            ),
            // The key check includes a repeated key.
            (
                r#""Volumes":{"a":{},"/b":{},"a":{}}"#,
                r#"Volumes: the path "a""#,
            ),
            (
                r#""ArgsEscaped":true"#,
                "ArgsEscaped: the field is not supported",
            ),
        ] {
            refuse(config(fields), &format!("config: {want}"));
        }
        for field in ["Healthcheck", "Memory", "MemorySwap", "CpuShares"] {
            for value in ["0", "false", "{}", "[]", r#""""#] {
                refuse(
                    config(&format!(r#""{field}":{value}"#)),
                    &format!("config: {field}: the field is not supported"),
                );
            }
        }
    }

    #[test]
    fn a_repeated_field_is_refused() {
        let object = |fields: &[&str]| format!("{{{}}}", fields.join(","));
        let top = [r#""architecture":"a""#, r#""os":"b""#, ROOTFS];
        for (field, values) in [
            ("architecture", &[r#""a""#][..]),
            ("os", &[r#""b""#]),
            ("rootfs", &[r#"{"type":"layers","diff_ids":[]}"#]),
            ("os.features", &["[]", "null"]),
            ("config", &["{}", "null"]),
        ] {
            for first in values {
                for second in values {
                    let mut fields = top.to_vec();
                    fields.retain(|f| !f.starts_with(&format!(r#""{field}":"#)));
                    let pair = format!(r#""{field}":{first},"{field}":{second}"#);
                    fields.push(&pair);
                    refuse(object(&fields), &format!("duplicate field `{field}`"));
                }
            }
        }
        for (field, rest) in [
            ("type", r#""diff_ids":[]"#),
            ("diff_ids", r#""type":"layers""#),
        ] {
            let value = if field == "type" { r#""layers""# } else { "[]" };
            let pair = format!(r#"{{"{field}":{value},{rest},"{field}":{value}}}"#);
            refuse(
                format!(r#"{{"architecture":"a","os":"b","rootfs":{pair}}}"#),
                &format!("rootfs: duplicate field `{field}`"),
            );
        }
        for (field, value) in [
            ("User", r#""a""#),
            ("WorkingDir", r#""/""#),
            ("StopSignal", r#""TERM""#),
            ("Env", "[]"),
            ("Entrypoint", "[]"),
            ("Cmd", "[]"),
            ("Labels", "{}"),
            ("Volumes", "{}"),
            ("ExposedPorts", "{}"),
            ("ArgsEscaped", "false"),
            ("Healthcheck", "{}"),
            ("Memory", "1"),
            ("MemorySwap", "1"),
            ("CpuShares", "1"),
        ] {
            for (first, second) in [
                (value, value),
                ("null", value),
                (value, "null"),
                ("null", "null"),
            ] {
                refuse(
                    config(&format!(r#""{field}":{first},"{field}":{second}"#)),
                    &format!("config: duplicate field `{field}`"),
                );
            }
        }
        // The two spellings give the same name.
        refuse(
            config(r#""\u0045nv":[],"Env":[]"#),
            "config: duplicate field `Env`",
        );
    }

    #[test]
    fn the_last_value_of_a_repeated_map_key_applies() {
        let parsed = accept(&config(
            r#""Labels":{"a":"1","b":"2","a":"3"},"Volumes":{"/a":{},"/a":{"x":1}},
            "ExposedPorts":{"80":{},"80":{}}"#,
        ));
        assert_eq!(parsed.labels["a"], "3");
        assert_eq!(parsed.labels.len(), 2);
        assert_eq!((parsed.volumes.len(), parsed.exposed_ports.len()), (1, 1));
        // The type of each value is checked.
        refuse(
            config(r#""Labels":{"a":1,"a":"x"}"#),
            "config: Labels: a: invalid type",
        );
        refuse(
            config(r#""Volumes":{"/a":null,"/a":{}}"#),
            "config: Volumes: /a: invalid type",
        );
    }

    #[test]
    fn an_unknown_field_is_ignored() {
        let deep = format!(
            r#""history":{}{}"#,
            "[".repeat(100_000),
            "]".repeat(100_000)
        );
        for text in [
            image(r#""variant":"v8","variant":1,"history":[{"created_by":"x"}],"Config":[]"#),
            image(r#""x":"\ud800","y":{"\udc00":1}"#),
            image(&deep),
            config(r#""user":1,"USER":[],"Shell":["sh"],"Shell":null,"StopTimeout":3"#),
            MINIMAL.replace(r#""type""#, r#""Type":1,"x":{},"x":[],"type""#),
        ] {
            assert_eq!(accept(&text), accept(MINIMAL));
        }
        // A string that the parser reads must be valid Unicode.
        refuse(config(r#""User":"\ud800""#), "config: User: ");
        // So must a field name of an object that the parser reads.
        for text in [
            image(r#""\ud800":1"#),
            config(r#""\ud800":1"#),
            config(r#""Volumes":{"/a":{"\ud800":1}}"#),
            config(r#""ExposedPorts":{"80":{"\ud800":1}}"#),
        ] {
            refuse(text, "hex escape");
        }
    }

    #[test]
    fn an_error_gives_the_path_of_the_field_and_the_position() {
        let text = config(r#""Env":"x""#);
        assert_eq!(
            OciConfig::parse(text.as_bytes()).unwrap_err().to_string(),
            format!(
                "invalid OCI config: config: Env: invalid type: string \"x\", expected a sequence \
                 at line 1 column {}",
                text.len() - 2
            )
        );
        refuse(image("\"x\\n\":+"), "x\\n: expected value at line 1");
        // The key of a map is a part of the path.
        for (fields, want) in [
            (
                r#""Volumes":{"/a":{"x":+}}"#,
                "config: Volumes: /a: x: expected value at line 1",
            ),
            (
                r#""Labels":{"ok":"1","bad":3}"#,
                "config: Labels: bad: invalid type: integer `3`, expected a string at line 1",
            ),
            (
                r#""Volumes":{"/a":{},"/bad":null}"#,
                "config: Volumes: /bad: invalid type: null, expected an object at line 1",
            ),
        ] {
            refuse(config(fields), want);
        }
    }
}
