//! The `.tombstone-commit` marker and the functions that write it.
//!
//! A `.tombstone-commit` object marks a deleted commit. Two operations write
//! the marker, and both write the same bytes:
//!
//! - A prune writes it for each commit that it removes, if the run has
//!   `--delete-commit` or the repository config sets
//!   `[core] tombstone-commits`.
//! - `fsck --add-tombstones` writes it for each commit whose parent commit
//!   object is absent. The same step removes that commit object.

use ostrya_core::{Checksum, DictBuilder, ObjectType, RepoMode, Type, loose_path, to_bytes};

use crate::error::Result;
use crate::repo_fs::RepoDir;

/// The GVariant type that a `.tombstone-commit` object holds.
const TOMBSTONE_SIGNATURE: &str = "a{sv}";
/// The one key that a `.tombstone-commit` dict carries.
const TOMBSTONE_KEY: &str = "commit";

/// Writes the `.tombstone-commit` marker that names `commit`.
///
/// The object is an `a{sv}` with one key, `commit`. Its `ay` value is the
/// commit checksum in lowercase hex, with a NUL terminator. `objects` is the
/// `objects/` handle of the repository. The write is
/// [`write_detached_blocking`](crate::commit::write_detached_blocking) with
/// no `tmp`, so it creates its temp file in the `tmp/` handle that the
/// repository handle keeps, and replaces an existing marker. If `flush` is
/// set, the write ends with a flush of the drive cache. A writer of many
/// tombstones clears it and runs one flush after the last tombstone.
pub(crate) fn write_tombstone(
    objects: &RepoDir,
    commit: &Checksum,
    mode: RepoMode,
    fsync: bool,
    flush: bool,
) -> Result<()> {
    let bytes = tombstone_bytes(commit)?;
    let dest = loose_path(commit, ObjectType::TombstoneCommit, mode);
    crate::commit::write_detached_blocking(None, objects, &dest, &bytes, fsync, flush)
}

/// Writes the `.tombstone-commit` marker that names `commit`, as
/// [`write_tombstone`] does with no flush, and with no sync of its fan-out
/// directory `objects/<xx>`.
///
/// `fanout` is the handle of the `objects/<xx>` directory of `commit`. The
/// write is [`write_metadata_in_fanout`](crate::commit::write_metadata_in_fanout)
/// of the name of the marker in that directory. With `fsync` set, the call
/// syncs the file. A writer of a batch of tombstones syncs each fan-out
/// directory of the batch one time after the last tombstone, and then
/// flushes the drive cache.
pub(crate) fn write_tombstone_in_batch(
    fanout: &RepoDir,
    commit: &Checksum,
    mode: RepoMode,
    fsync: bool,
) -> Result<()> {
    let bytes = tombstone_bytes(commit)?;
    let dest = loose_path(commit, ObjectType::TombstoneCommit, mode);
    let leaf = dest.split_once('/').map_or(dest.as_str(), |(_, leaf)| leaf);
    crate::commit::write_metadata_in_fanout(fanout, leaf, &bytes, fsync)
}

/// Returns the bytes of the `.tombstone-commit` marker that names `commit`.
fn tombstone_bytes(commit: &Checksum) -> Result<Vec<u8>> {
    let mut payload = commit.to_hex().into_bytes();
    payload.push(0);
    let mut builder = DictBuilder::new();
    builder.insert_bytes(TOMBSTONE_KEY, &payload);
    let ty = Type::parse(TOMBSTONE_SIGNATURE).map_err(ostrya_core::Error::from)?;
    Ok(to_bytes(&ty, &builder.build()).map_err(ostrya_core::Error::from)?)
}
