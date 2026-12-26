# Following Better Auth

`main` follows the stable releases of Better Auth, the branch `beta` its
prereleases. Each branch knows one version of each channel, and
`upstream/versions.json` says which:

| Member | Meaning |
|---|---|
| `track` | The channel this branch follows: `stable` on `main`, `beta` on `beta` |
| `stable`, `beta` | Version and commit of the last known release |
| `base` | The last stable version whose changes the beta contains |
| `extraPackages` | Packages that only this release has |
| `companions` | The versions of better-call and other packages that the release requires and that are a part of its behavior |

Everything else is derived from the tracked version: the manifests in
`upstream/<version>/`, the packages that the conformance suite installs, the
source that `tools/parity` reads the test cases from, and
`betterauth.UpstreamVersion`.

## New versions

The workflow [upstream-watch](../.github/workflows/upstream-watch.yml) asks npm
once a day for the dist-tags `latest` and `beta`. For each new version it opens
an issue that lists

- changes of the manifest: endpoints, inputs, error codes, columns, cookies, limits,
- changed dependencies, such as a new better-call,
- changed source files per module, with the Go packages that belong to it,
- new test cases without a ledger entry, changed ones with the Go tests that
  cover them, and removed ones.

An issue that replaces an older one of the same channel closes it. The report
starts at the version the branch knows, so nothing gets lost when several
releases are skipped. The same report on your machine, which needs Node 26 and
pnpm:

```sh
go run ./tools/upstreamwatch -channel stable                    # what npm has now
go run ./tools/upstreamwatch -channel stable -to 1.7.33         # a certain version
go run ./tools/upstreamwatch -channel stable -to 1.7.33 -no-manifest   # faster
go run ./tools/upstreamwatch -from 1.7.32 -to 1.7.33 -diff sso  # source and tests of one module
```

It does not change the working tree. Clones of the releases stay in the user's
cache directory under `better-auth-go/upstream/v<version>`.

## A new stable version on `main`

The example is 1.7.33. Start the databases with `scripts/testdb.sh up`.

1. **Switch the versions.**

   ```sh
   git switch --create upstream-1.7.33 main
   node upstream/update.mjs stable 1.7.33
   ```

   This changes `versions.json`, extracts the manifests again, pins the packages
   of `upstream/extract` and `conformance` with their lockfiles, updates
   `plugins/openapi/upstream.json`, and replaces the version in `auth.go`,
   `README.md` and `docs/configuration.md`. It fails if upstream has no tag for
   the version. Commit the result on its own, so that the rest of the diff is
   about behavior.

2. **Compare the declarations.**

   ```sh
   go test ./parity
   ```

   The manifest test lists every endpoint, input, error code, column, cookie and
   limit that differs. An entry for a difference that has to stay goes to
   `parity/accepted.json` with its reason. Something that comes later goes to
   `parity/pending.json`.

3. **Read the changes of the source.** Go through the table in the issue, module
   by module, with `-diff`. This is the only step that finds changes without a
   test and without a trace in the manifest, for example a check that was added
   to a handler. The release notes tell the reason for most of them. If
   better-call has a new version, read its changes as well: the router, cookies,
   validation and errors come from there.

4. **Implement them**, with a Go test for each behavior. The rules are in
   [design.md](design.md). Add options to
   [configuration.md](configuration.md); a test compares that page with the Go
   configuration.

5. **Update the ledger.**

   ```sh
   go run ./tools/parity                # names entries whose case is gone or renamed
   go run ./tools/parity -missing all   # cases without an entry
   ```

   For a changed case, look at the Go test behind it: it may still pass and no
   longer say what upstream says. The command also writes `parity/REPORT.md`.

6. **Run the conformance suite.**

   ```sh
   eval "$(scripts/testdb.sh env)"
   cd conformance
   pnpm self          # upstream against itself
   pnpm conformance   # upstream against Go
   ```

   When `pnpm self` fails, a scenario expects something that upstream no longer
   does; change the scenario first. A difference in the second run is a bug in the
   Go server, unless `conformance/known-differences.json` gives a reason. Add
   scenarios for new endpoints; `pnpm conformance --coverage` lists the ones that
   no scenario reaches.

7. **Refresh recorded values** if the code behind them has changed. Some tests
   compare with files that a script made with the published packages. Each script
   says how to run it:

   | Values | Script | Packages from |
   |---|---|---|
   | social providers | `social/testdata/upstream.mjs` | `conformance/node_modules` |
   | validation messages | `bind/testdata/gen.mjs` | `conformance/node_modules` |
   | origins, hosts, IP addresses | `netx/testdata/gen.mjs` | `conformance/node_modules` |
   | cookies | `cookie/testdata/vectors.mjs` | `conformance` |
   | SAML, SSO | `plugins/sso/internal/saml/testdata/vectors.mjs`, `plugins/sso/testdata/references.mjs` | `conformance` |
   | JWT, encryption, passwords | `jose/testdata/vectors.mjs`, `secret/testdata/vectors.mjs` | a directory with `npm install --ignore-scripts better-auth@1.7.33` |
   | statements of migrations | `adapters/internal/sqldbtest/testdata/upstream.mjs` | the same, with the database drivers |

8. **Check everything** and open a pull request that closes the issue.

   ```sh
   go vet ./... && go test -race ./...
   for db in postgres mysql mongodb; do BETTERAUTH_TEST_DB=$db go test . ./plugins/...; done
   ```

   CI runs the same, the conformance suite and the parity check with the results
   of the tests. Set the client in `examples/tanstack-start/web` to the new
   version too.

Afterwards merge `main` into `beta`. In `upstream/versions.json` keep `track` and
`beta` of the beta branch and take `stable` from `main`. Then run
`node upstream/update.mjs --track beta`. It writes the manifests, pins and version
numbers that belong to the result, so conflicts in those files can be resolved
with either side.

## The `beta` branch

### Start it

```sh
git switch --create beta main
node upstream/update.mjs --track beta
```

From here on the branch compares itself with the beta. `go test ./parity`,
`go run ./tools/parity` and the conformance suite now fail with everything
that the beta changes since the stable version, which is the list of work:
`go run ./tools/manifestdiff stable beta` prints the part of it that is in the
manifests, and `go run ./tools/upstreamwatch -channel stable -to 1.8.0-beta.13`
all of it. Until the list is done, keep the branch unpushed, or entries that
come later in `parity/pending.json`.

A beta often lacks the last fixes of the stable version. They stay in Go. Set
`base` of `beta` to the stable version the beta has branched off or merged last
(`git log` of the upstream tag shows it). `tools/parity` then accepts ledger
entries for cases that are in the stable version and neither in the beta nor in
`base`; `go run ./tools/parity -ahead` lists them. Where the difference shows in
a response, `conformance/known-differences.json` says so.

As soon as the branch exists on GitHub, the workflow compares it with the
dist-tag `beta`. Before that it uses `main`, and the issue contains the two
commands above.

### A new beta

The steps are those of a stable version, with the other channel and base:

```sh
git switch --create upstream-1.8.0-beta.14 beta
node upstream/update.mjs beta 1.8.0-beta.14
```

Update `base` if the beta has caught up with a stable version, and remove the
known differences and accepted entries that this resolves.

If the release has a package that no earlier one had, add it to `extraPackages`
of `beta` in `versions.json` before running the command, and add its plugin to
`upstream/extract/src/plugins.ts`. A package that `main` gets later moves from
there to the `package.json` and `pnpm-workspace.yaml` of `upstream/extract` and
`conformance`.

`beta` gets fixes for `main` by merging `main`, as described above. Work for the
beta is never merged into `main` before the release.

### The beta becomes stable

When 1.8.0 is the new `latest`, do not update `main` from 1.7 step by step.
Bring `beta` to the final version and merge it:

```sh
git switch --create upstream-1.8.0 beta
# in upstream/versions.json, move extraPackages from beta to stable
node upstream/update.mjs stable 1.8.0
node upstream/update.mjs --track stable
```

Work through the steps above, from 2 to 8, then merge into `main`. The report for
the difference to the last beta is
`go run ./tools/upstreamwatch -channel stable -from 1.8.0-beta.14 -to 1.8.0`.
`beta` rests until upstream publishes the first prerelease of the next version.

## Releases of this module

Releases are made from `main`. The notes name the upstream version the release is
compatible with. Until 1.0, a release that changes the Go API raises the minor
version, and its notes say what to adjust; everything else, including a new
upstream patch, raises the patch version.

Tag only a commit whose CI run on `main` has passed. The Go module proxy keeps a
version forever, so a tag is never moved; a mistake gets a new version and a
`retract` line in `go.mod`.

```sh
git tag --annotate v0.1.1 --message "v0.1.1, compatible with Better Auth 1.7.33" <commit>
git push origin v0.1.1
gh release create v0.1.1 --verify-tag --notes-file notes.md
```

`beta` has no releases and is installed by its branch name.
