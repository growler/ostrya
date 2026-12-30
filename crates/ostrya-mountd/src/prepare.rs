//! The preparation of a mount: the open of a repository, the resolution of a
//! revision in it, and the selection, the open, or the build of the image of
//! the commit.
//!
//! The resolution refuses a commit that is absent or partial.
//!
//! [`Resolved`] holds the open repository and the commit together, so a
//! caller can read the repository before it prepares the image. Each error is
//! the text for the user.

use std::os::fd::{AsFd, OwnedFd};
use std::path::Path;

use ostrya::{COMPOSEFS_RELATION, Checksum, CommitState, ComposefsImageSource, Repo};
use ostrya_mount::Verity;
use ostrya_mount::sys::open_dir;
use rustix::fs::CWD;

use crate::repo::{DEFAULT_MAX_IMAGE_SIZE, RepoPlan, build_image, find_image};

/// The image of a mount, and where it comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageSource {
    /// The image of the image commit that a field of the commit names.
    Named(ComposefsImageSource, Checksum),
    /// An image that is built in memory.
    Built,
}

impl std::fmt::Display for ImageSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ImageSource::Named(source, image) => write!(f, "{source} {image}"),
            ImageSource::Built => f.write_str("built"),
        }
    }
}

/// What a mount in the process of the caller takes from the repository.
#[derive(Debug)]
pub struct DirectImage {
    /// The commit of the revision.
    pub commit: Checksum,
    /// The `verity` option of the composefs overlay.
    pub verity: Verity,
    /// The `objects` directory of the repository.
    pub objects: OwnedFd,
    /// The image, or `None` for an image that `fake` does not build.
    pub image: Option<OwnedFd>,
    /// The source of the image.
    pub source: ImageSource,
}

/// An open repository and the commit that a revision names in it.
///
/// At the resolution, the repository holds the commit object, and the commit
/// has no partial marker. The commit stays the same if a ref moves after the
/// resolution.
#[derive(Debug)]
pub struct Resolved {
    repo: Repo,
    commit: Checksum,
}

impl Resolved {
    /// Opens the repository at `path` in the strict open mode, and resolves
    /// `rev` in it. A caller that mounts in its own process uses this open.
    ///
    /// The thread that polls the future opens the directory `path`, and each
    /// later open is relative to its descriptor. The descriptors thus belong
    /// to the mount namespace of that thread at the time of the call.
    pub async fn open_strict(path: &Path, rev: &str) -> Result<Resolved, String> {
        // The strict open takes a directory descriptor and a path below it,
        // and duplicates the descriptor, so the call opens the repository
        // directory first.
        let dir = open_dir(CWD, path).map_err(|e| open_failure(path, &e))?;
        let repo = Repo::open_at_strict(dir.as_fd(), Path::new("."))
            .await
            .map_err(|e| open_failure(path, &e))?;
        drop(dir);
        let commit = resolve(&repo, rev).await?;
        Ok(Resolved { repo, commit })
    }

    /// Opens the repository at `path` with [`Repo::open`], and resolves `rev`
    /// in it. A client of the mount daemon uses this open.
    pub async fn open(path: &Path, rev: &str) -> Result<Resolved, String> {
        let repo = Repo::open(path).await.map_err(|e| open_failure(path, &e))?;
        let commit = resolve(&repo, rev).await?;
        Ok(Resolved { repo, commit })
    }

    /// Returns the open repository.
    pub fn repo(&self) -> &Repo {
        &self.repo
    }

    /// Returns the commit of the revision.
    pub fn commit(&self) -> Checksum {
        self.commit
    }

    /// Reads the relations of the commit, and returns the source of the image
    /// that a client asks the mount daemon for: the image commit of the first
    /// entry [`COMPOSEFS_RELATION`] of the attachments, else of the
    /// supplements, else a built image.
    ///
    /// The call opens no image and checks no mode. The daemon does each check.
    pub async fn image_source(&self) -> Result<ImageSource, String> {
        let relations = self
            .repo
            .read_commit_relations(&self.commit)
            .await
            .map_err(|e| format!("read the relations of commit {}: {e}", self.commit))?;
        let named = |list: &[(String, Checksum)], source| {
            list.iter()
                .find(|(name, _)| name == COMPOSEFS_RELATION)
                .map(|(_, image)| ImageSource::Named(source, *image))
        };
        Ok(
            named(&relations.attachments, ComposefsImageSource::Attachment)
                .or_else(|| named(&relations.supplements, ComposefsImageSource::Supplement))
                .unwrap_or(ImageSource::Built),
        )
    }

    /// Checks the mode of the repository, reads the verity choice, and opens
    /// the image of the commit for a mount in the process of the caller. If
    /// the commit names no image commit, the call builds an image of at most
    /// [`DEFAULT_MAX_IMAGE_SIZE`] bytes.
    ///
    /// With `fake`, the call does each check and opens a named image, but
    /// builds no image.
    ///
    /// The call closes the repository. The descriptors of the result stay
    /// open.
    pub async fn prepare_image(self, fake: bool) -> Result<DirectImage, String> {
        let Resolved { repo, commit } = self;
        let plan = RepoPlan::new(&repo).map_err(|e| e.to_string())?;
        let named = find_image(&repo, &commit)
            .await
            .map_err(|e| e.to_string())?;
        let (image, source) = match named {
            Some((image, source, image_commit)) => {
                (Some(image), ImageSource::Named(source, image_commit))
            }
            None if fake => (None, ImageSource::Built),
            None => {
                let image = build_image(&repo, &commit, &plan, DEFAULT_MAX_IMAGE_SIZE)
                    .await
                    .map_err(|e| e.to_string())?;
                (Some(image), ImageSource::Built)
            }
        };
        let objects = repo
            .objects_dir()
            .try_clone_to_owned()
            .map_err(|e| format!("dup objects: {e}"))?;
        Ok(DirectImage {
            commit,
            verity: plan.verity,
            objects,
            image,
            source,
        })
    }
}

/// Returns the text of a failed open of the repository at `path`.
fn open_failure(path: &Path, e: &dyn std::fmt::Display) -> String {
    format!("open the repository {}: {e}", path.display())
}

/// Resolves `rev` in `repo` to a commit checksum, and refuses a commit whose
/// object is absent or that has a partial marker.
///
/// A commit that the resolution reads before the final commit can be partial.
async fn resolve(repo: &Repo, rev: &str) -> Result<Checksum, String> {
    let failure = |e: ostrya::Error| format!("resolve {rev}: {e}");
    let Some(commit) = repo.resolve_rev(rev, false).await.map_err(failure)? else {
        return Err(format!("the revision {rev} names no commit"));
    };
    // A full checksum and a ref resolve without a read of the commit object.
    let (_, state) = repo.load_commit(&commit).await.map_err(failure)?;
    match state {
        CommitState::Normal => Ok(commit),
        CommitState::Partial => Err(format!(
            "commit {commit} is partial, and a mount needs a complete commit. Pull the \
             complete commit first"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_text_of_a_source_names_the_field_and_the_image_commit() {
        let image: Checksum = "b".repeat(64).parse().unwrap();
        assert_eq!(
            ImageSource::Named(ComposefsImageSource::Attachment, image).to_string(),
            format!("attachment {image}")
        );
        assert_eq!(
            ImageSource::Named(ComposefsImageSource::Supplement, image).to_string(),
            format!("supplement {image}")
        );
        assert_eq!(ImageSource::Built.to_string(), "built");
    }
}
