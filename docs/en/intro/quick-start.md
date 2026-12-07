# Quick start {#intro-quick-start}

This page is for the operator who uses `ostrya` for the first time. It gives two
procedures. The first makes a repository, commits a directory, shows the log,
and checks the commit out. The second serves the repository over HTTP, adds it
as a remote of a second repository, and pulls the commit. The
[Overview](index.md#intro-repository) defines the terms repository, commit, ref,
and mode.

## Conditions {#intro-quick-start-conditions}

- The command `ostrya` is installed. See [Install](install.md).
- The working directory is empty. Run each command in this directory.
- The file system of the working directory accepts user extended attributes. The
  second repository has the mode `bare-user`, which keeps the metadata of each
  file in an extended attribute.
- No other program listens on the TCP port 8000 of the address `127.0.0.1`.

## Make a commit and check it out {#intro-quick-start-commit}

1. Make a repository in the mode `archive`:

   ```sh
   ostrya init --repo=repo --mode=archive
   ```

2. Make a directory with one file:

   ```sh
   mkdir -p rootfs/etc && echo example > rootfs/etc/hostname
   ```

3. Commit the directory to the ref `exampleos/stable`. The command writes the
   checksum of the new commit:

   ```sh
   ostrya commit --repo=repo --branch=exampleos/stable --subject='Build 1' rootfs
   ```

   ```text
   4d1820f90635a7d9fff29974ea1763260fc3eed3fd37eeba4b9cfc65fe1172f7
   ```

4. Show the log of the ref:

   ```sh
   ostrya log --repo=repo exampleos/stable
   ```

   ```text
   commit 4d1820f90635a7d9fff29974ea1763260fc3eed3fd37eeba4b9cfc65fe1172f7
   ContentChecksum:  fb2b61c80410355ba0a94b2c96b97cb7bace3415e5db0ba11fb549d5d87d388f
   Date:  2026-12-06 15:36:17 +0000

       Build 1

   ```

   The checksums and the date in your output can be different from the output on
   this page. The commit records the time. The tree records the owner and the
   mode of each file.

5. Check the commit out into the directory `checkout`:

   ```sh
   ostrya checkout --repo=repo exampleos/stable checkout
   ```

6. Read the file in the checkout:

   ```sh
   cat checkout/etc/hostname
   ```

   ```text
   example
   ```

## Serve the repository and pull from it {#intro-quick-start-pull}

1. Start the HTTP server of the repository in the background. The server writes
   its URL:

   ```sh
   ostrya serve --repo=repo --listen=127.0.0.1:8000 &
   ```

   ```text
   http://127.0.0.1:8000/
   ```

2. Make a second repository in the mode `bare-user`:

   ```sh
   ostrya init --repo=client --mode=bare-user
   ```

3. Add the server as the remote `origin` of the second repository. The commit
   has no signature. Thus the option `--no-gpg-verify` sets the remote to not
   verify GPG signatures:

   ```sh
   ostrya remote add --repo=client --no-gpg-verify origin http://127.0.0.1:8000/
   ```

4. Pull the ref from the remote:

   ```sh
   ostrya pull --repo=client origin exampleos/stable
   ```

   ```text
   5 metadata, 1 content objects fetched; 306 B transferred in 0 seconds; 8 bytes content written
   ```

5. List the refs of the second repository:

   ```sh
   ostrya refs --repo=client
   ```

   ```text
   origin:exampleos/stable
   ```

6. Stop the server:

   ```sh
   kill %1
   ```

## Result {#intro-quick-start-result}

The repository `repo` holds the commit at the ref `exampleos/stable`. The
directory `checkout` holds the tree of the commit. The repository `client` holds
the same commit at the ref `origin:exampleos/stable`.

## Reference {#intro-quick-start-reference}

- [ostrya-init(1)](../man/ostrya-init.1.md),
  [ostrya-commit(1)](../man/ostrya-commit.1.md),
  [ostrya-log(1)](../man/ostrya-log.1.md), and
  [ostrya-checkout(1)](../man/ostrya-checkout.1.md): the commands of the first
  procedure.
- [ostrya-serve(1)](../man/ostrya-serve.1.md),
  [ostrya-remote(1)](../man/ostrya-remote.1.md),
  [ostrya-pull(1)](../man/ostrya-pull.1.md), and
  [ostrya-refs(1)](../man/ostrya-refs.1.md): the commands of the second
  procedure.
- [Modes](../man/ostrya-repo.5.md#ostrya-repo-5-modes) in `ostrya-repo(5)`: the
  modes `archive` and `bare-user`.
