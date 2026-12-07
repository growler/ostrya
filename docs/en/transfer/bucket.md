# Bucket repositories {#transfer-bucket}

This page is for the operator who publishes commits in an S3 bucket. A bucket
repository is a repository in the archive layout below a prefix of a bucket.
`ostrya` reads and writes it with signed S3 requests. No program of Ostrya runs
on the server. On this page, you create a bucket repository, push to it, pull
from it, and check and prune it.

## Conditions {#transfer-bucket-conditions}

- The command `ostrya` is installed with its default features, which hold the
  feature `s3`. See [Install](../intro/install.md).
- The command `rclone`, version 1.76.0 or later, is installed. Its command
  `rclone serve s3` is the S3 server of this page.
- The working directory is empty. Run each command in this directory.
- The file system of the working directory accepts user extended attributes,
  because the client repository has the mode `bare-user`.
- No other program listens on the TCP port 8002 of the address `127.0.0.1`.

The checksums, the dates, and the paths in your output are different from the
output on this page.

This page uses an S3 server on a loopback address over plain HTTP. Thus, each
command that sends a request to the S3 server gives
[`--allow-cleartext-credentials`](../man/ostrya-push.1.md#ostrya-push-1-opt-allow-cleartext-credentials).
A production bucket has an `https://` endpoint, or it is on AWS with no
endpoint. It does not need this option.

## Start the S3 server {#transfer-bucket-server}

1. Make a repository. Then commit a directory:

   ```sh
   ostrya init --repo=repo --mode=archive
   mkdir -p rootfs/etc && echo example > rootfs/etc/hostname
   ostrya commit --repo=repo --branch=exampleos/stable --subject='Build 1' rootfs
   ```

   ```text
   1c813d2594c6679db591bd550a5537df87c665b78d5ed84c8ef99b17d02296cc
   ```

2. Make the directory of the bucket `exampleos`. Then start the S3 server in the
   background. The server takes the key pair `EXAMPLEKEY` and `EXAMPLESECRET`.
   It writes its log to `rclone.log`:

   ```sh
   mkdir -p s3/exampleos
   rclone serve s3 --config /dev/null --auth-key EXAMPLEKEY,EXAMPLESECRET --addr 127.0.0.1:8002 s3 2> rclone.log &
   ```

3. Give the key pair to `ostrya`:

   ```sh
   export AWS_ACCESS_KEY_ID=EXAMPLEKEY AWS_SECRET_ACCESS_KEY=EXAMPLESECRET
   ```

## The credentials {#transfer-bucket-credentials}

`ostrya` signs each request with a key pair of the S3 server. It reads the key
pair from the variables [`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, and
`AWS_SESSION_TOKEN`](../man/ostrya-config.1.md#ostrya-config-1-environment-aws-access-key-id).
If these variables are not set, it reads the shared AWS files
`~/.aws/credentials` and `~/.aws/config`. If the key `s3-profile` or the option
[`--s3-profile`](../man/ostrya-pull.1.md#ostrya-pull-1-opt-s3-profile) names a
profile, `ostrya` ignores these variables. It then reads the key pair from the
shared AWS files. A remote key or an option gives the region, the endpoint, the
addressing style, and the profile of the shared AWS files:

- [`s3-region`](../man/ostrya-config.1.md#ostrya-config-1-remote-keys-s3-region)
- [`s3-endpoint`](../man/ostrya-config.1.md#ostrya-config-1-remote-keys-s3-endpoint)
- [`s3-addressing`](../man/ostrya-config.1.md#ostrya-config-1-remote-keys-s3-addressing)
- [`s3-profile`](../man/ostrya-config.1.md#ostrya-config-1-remote-keys-s3-profile)

See [Environment](../man/ostrya-config.1.md#ostrya-config-1-environment) for the
order of the sources.

## Create a bucket repository and push to it {#transfer-bucket-push}

1. Add the bucket repository as the remote `bucket`. The command writes the
   `s3://` address to the keys
   [`pull-url`](../man/ostrya-config.1.md#ostrya-config-1-remote-keys-pull-url)
   and
   [`push-url`](../man/ostrya-config.1.md#ostrya-config-1-remote-keys-push-url):

   ```sh
   ostrya remote add --repo=repo --no-gpg-verify --set=s3-endpoint=http://127.0.0.1:8002 bucket s3://exampleos/repo
   ostrya config --repo=repo --group='remote "bucket"' get push-url
   ```

   ```text
   s3://exampleos/repo
   ```

2. Create the bucket repository. The command writes the `config` file of the
   bucket repository:

   ```sh
   ostrya remote init --repo=repo --allow-cleartext-credentials bucket
   ```

3. Push the ref:

   ```sh
   ostrya push --repo=repo --allow-cleartext-credentials bucket exampleos/stable
   ```

   ```text
   exampleos/stable (new) 1c813d2594c6679db591bd550a5537df87c665b78d5ed84c8ef99b17d02296cc
   ```

4. Write the summary of the bucket repository:

   ```sh
   ostrya remote summary --repo=repo -u --allow-cleartext-credentials bucket
   ```

A push to a bucket repository writes no summary. A pull of a ref that the
summary lists takes the commit of the summary. After each push, write the
summary again. If you do not, a pull takes the old commit.

## Pull from a bucket repository {#transfer-bucket-pull}

1. Make a client repository, and add the bucket repository as a remote:

   ```sh
   ostrya init --repo=client --mode=bare-user
   ostrya remote add --repo=client --no-gpg-verify --set=s3-endpoint=http://127.0.0.1:8002 bucket s3://exampleos/repo
   ```

2. List the refs of the bucket repository. Then pull the ref:

   ```sh
   ostrya remote refs --repo=client --allow-cleartext-credentials bucket
   ostrya pull --repo=client --allow-cleartext-credentials bucket exampleos/stable
   ```

   ```text
   bucket:exampleos/stable
   5 metadata, 1 content objects fetched; 306 B transferred in 0 seconds; 8 bytes content written
   ```

## Check and prune a bucket repository {#transfer-bucket-maintain}

1. Commit a second build, push it, and write the summary again:

   ```sh
   echo v2 > rootfs/etc/motd
   ostrya commit --repo=repo --branch=exampleos/stable --subject='Build 2' rootfs
   ostrya push --repo=repo --allow-cleartext-credentials bucket exampleos/stable
   ostrya remote summary --repo=repo -u --allow-cleartext-credentials bucket
   ```

   ```text
   cb1f71edc65987b34456b05157e852b47bfa7b88d6d6c965a6bbbdd662ea5d7c
   exampleos/stable 1c813d2594c6679db591bd550a5537df87c665b78d5ed84c8ef99b17d02296cc cb1f71edc65987b34456b05157e852b47bfa7b88d6d6c965a6bbbdd662ea5d7c
   ```

2. Check the bucket repository. The command reads each object that a commit
   reaches:

   ```sh
   ostrya remote fsck --repo=repo --allow-cleartext-credentials bucket
   ```

   ```text
   Listed 9 objects
   Checked 2 commits and 7 objects, 666 bytes
   0 objects not reached by a commit
   fsck of the bucket repository s3://exampleos/repo: no errors found
   ```

3. Prune the bucket repository. The command deletes each object that the commits
   of the refs and the commits of the summary do not reach. With
   [`--depth=0`](../man/ostrya-remote.1.md#ostrya-remote-1-prune-opt-depth), the
   command keeps no parent commit:

   ```sh
   ostrya remote prune --repo=repo --allow-cleartext-credentials --refs-only --depth=0 bucket
   ```

   ```text
   Total objects: 9
   Deleted 3 objects, 250 bytes freed
   ```

4. Pull the second build into the client:

   ```sh
   ostrya pull --repo=client --allow-cleartext-credentials bucket exampleos/stable
   ```

   ```text
   4 metadata, 1 content objects fetched; 360 B transferred in 0 seconds; 3 bytes content written
   ```

5. Stop the S3 server:

   ```sh
   kill %1
   ```

`ostrya remote fsck`
[`--delete`](../man/ostrya-remote.1.md#ostrya-remote-1-fsck-opt-delete) repairs
a bucket repository. It marks each commit that reaches a bad or a missing object
as partial. It also deletes the bad objects. A later push of the commit uploads
the missing objects again.

## The writer lock {#transfer-bucket-lock}

A bucket repository has one writer at a time. The writer lock is the key
[`extensions/ostrya/lock`](../man/ostrya-repo.5.md#ostrya-repo-5-bucket-repositories-extensions-ostrya-lock)
of the bucket repository. An init, a push, a prune, an update of the summary,
and a repair take the writer lock. Each of them removes the lock at the end. A
read takes no lock. A second writer fails while the lock is in the bucket.

The lock needs an S3 server that honors the conditional headers `If-None-Match`
and `If-Match`. Before a writer takes the lock, it tests the server with
`If-None-Match: *`. On a server that ignores this header, each writer fails
before it takes the lock. The test does not cover `If-Match`.

A server can ignore only `If-Match`. On such a server, the release or the break
of a lock can remove a new lock. A second writer can take this new lock between
the two requests of the release or the break. The second writer then loses its
lock. `rclone serve s3` honors the two headers from version 1.76.0.

The lock has no expiry time. If a writer stops before it removes the lock, the
lock stays. To remove this lock, make sure that no writer runs. Then give
[`--break-lock`](../man/ostrya-push.1.md#ostrya-push-1-opt-break-lock) to the
next write. The command removes the lock of the other writer. After a write that
succeeds, the command writes one `warning:` line that names the holder of the
removed lock.

## Result {#transfer-bucket-result}

The bucket `exampleos` holds a bucket repository below the prefix `repo`, with
the second build at `exampleos/stable` and a summary. The repository `client`
holds the two builds.

## Reference {#transfer-bucket-reference}

- [ostrya-remote(1)](../man/ostrya-remote.1.md): `remote init`, `remote fsck`,
  `remote prune`, `remote refs`, and `remote summary`.
- [ostrya-push(1)](../man/ostrya-push.1.md) and
  [ostrya-pull(1)](../man/ostrya-pull.1.md): a push and a pull with an `s3://`
  address, and the `--s3-*` options.
- [Bucket
  repositories](../man/ostrya-repo.5.md#ostrya-repo-5-bucket-repositories) in
  `ostrya-repo(5)`: the files of a bucket repository.
- [Push and pull
  extensions](../man/ostrya-config.1.md#ostrya-config-1-push-and-pull-extensions)
  and [Environment](../man/ostrya-config.1.md#ostrya-config-1-environment): the
  S3 keys of a remote and the AWS variables.
- [The S3 bucket repository](../format/extensions/s3-bucket.md): the address,
  the keys, the writer lock, and each operation on a bucket repository.
