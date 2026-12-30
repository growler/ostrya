//! The parse of the spec `REPO:REV`, which names a repository and a revision
//! in it.

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;

/// Splits the spec `REPO:REV` at the first colon, and returns the repository
/// path and the revision.
///
/// The path keeps its bytes, also bytes that are not UTF-8. The call refuses
/// a spec with no colon, an empty path, an empty revision, and a revision
/// that is not UTF-8. It does not parse the revision. The error is the text
/// for the user.
pub fn parse_spec(spec: &OsStr) -> Result<(PathBuf, String), String> {
    let bytes = spec.as_bytes();
    let Some(at) = bytes.iter().position(|b| *b == b':') else {
        return Err(format!(
            "the spec {} has no colon: give REPO:REV",
            spec.display()
        ));
    };
    let (repo, rev) = (&bytes[..at], &bytes[at + 1..]);
    if repo.is_empty() {
        return Err(format!(
            "the spec {} has no repository path: give REPO:REV",
            spec.display()
        ));
    }
    if rev.is_empty() {
        return Err(format!(
            "the spec {} has no revision: give REPO:REV",
            spec.display()
        ));
    }
    let rev = std::str::from_utf8(rev)
        .map_err(|_| format!("the revision of the spec {} is not UTF-8", spec.display()))?;
    Ok((PathBuf::from(OsStr::from_bytes(repo)), rev.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_spec_splits_at_the_first_colon() {
        let split = |spec: &str| parse_spec(OsStr::new(spec)).unwrap();
        let commit = "a".repeat(64);
        assert_eq!(
            split(&format!("/srv/repo:{commit}")),
            (PathBuf::from("/srv/repo"), commit.clone())
        );
        assert_eq!(
            split("repo:main"),
            (PathBuf::from("repo"), "main".to_owned())
        );
        assert_eq!(
            split("/srv/repo:origin:os/x86_64"),
            (PathBuf::from("/srv/repo"), "origin:os/x86_64".to_owned())
        );
        assert_eq!(
            split("/srv/repo:@org.example.Os:os/stable"),
            (
                PathBuf::from("/srv/repo"),
                "@org.example.Os:os/stable".to_owned()
            )
        );
        assert_eq!(
            split("/srv/repo:a^"),
            (PathBuf::from("/srv/repo"), "a^".to_owned())
        );
        assert_eq!(
            split("/srv/repo:main#role/mp"),
            (PathBuf::from("/srv/repo"), "main#role/mp".to_owned())
        );
        assert_eq!(
            split("/srv/repo:origin:main^#role/mp#boot/uki"),
            (
                PathBuf::from("/srv/repo"),
                "origin:main^#role/mp#boot/uki".to_owned()
            )
        );
    }

    #[test]
    fn a_spec_with_an_empty_part_or_no_colon_is_refused() {
        let refuse = |spec: &OsStr, what: &str| {
            let err = parse_spec(spec).unwrap_err();
            assert!(err.contains(what), "{err}");
        };
        refuse(OsStr::new("/srv/repo"), "has no colon");
        refuse(OsStr::new(":main"), "has no repository path");
        refuse(OsStr::new("/srv/repo:"), "has no revision");
        refuse(OsStr::new(":"), "has no repository path");
        refuse(OsStr::from_bytes(b"/srv/repo:\xff"), "is not UTF-8");
        let (repo, _) = parse_spec(OsStr::from_bytes(b"/srv/\xff:main")).unwrap();
        assert_eq!(repo.as_os_str().as_bytes(), b"/srv/\xff");
    }
}
