# Contributing to shairplay-rust

Thank you for your interest in contributing!

## Getting Started

```bash
git clone https://github.com/metaneutrons/shairplay-rust.git
cd shairplay-rust
brew install lefthook gitleaks
lefthook install
cargo nextest run --workspace --all-features --locked
```

Rust is selected from `rust-toolchain.toml`. The crate's tested minimum Rust
version remains the `rust-version` declared in `Cargo.toml`.

## Branches and Commits

Create a short-lived branch from `main`. Use `feat/`, `fix/`, `docs/`,
`refactor/`, or `chore/` followed by a concise kebab-case description.

All commit messages and pull-request titles follow
[Conventional Commits](https://www.conventionalcommits.org/). Keep the subject
at or below 100 characters. A squash merge uses the pull-request title as the
commit subject and its body as the commit body.

## Engineering Guidelines

- No unsafe code: `unsafe_code = "forbid"` is enforced workspace-wide.
- Document every public item and every observable compatibility change.
- Add regression tests for corrected behavior.
- Preserve the MSRV unless a deliberate, documented breaking change raises it.
- Avoid platform assumptions outside explicitly gated modules.

Run the same principal checks used by CI before opening a pull request:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo nextest run --workspace --all-features --locked
cargo deny check
```

`lefthook run pre-push` runs the bounded local subset. Full platform and
coverage matrices remain CI responsibilities. If a hook is unavailable, run
its documented command directly; do not bypass a failing check.

## Feature Flags

| Flag | Description |
|------|-------------|
| (default) | AP1 only |
| `resample` | Adds rubato for sample rate conversion |
| `ap2` | AirPlay 2 (implies `resample`) |
| `video` | Screen mirroring (implies `ap2`) |

## Release Process

Releases are fully automated via [release-please](https://github.com/googleapis/release-please):

1. Develop on a feature branch and open a pull request to `main`.
2. Wait for the aggregate `CI Success` check and resolve review threads.
3. Squash-merge the pull request.
4. Release Please updates its release pull request, including the version,
   changelog, and lockfile.
5. Merge the release pull request when the next version is ready.
6. Release Please creates an immutable `v*` tag and a draft GitHub Release.
7. The release workflow packages and verifies the crate, publishes through
   crates.io Trusted Publishing, verifies the registry result, and only then
   promotes the GitHub Release to latest.

Historical `shairplay-v*` tags remain immutable compatibility references. New
releases use `vX.Y.Z`; release titles can be normalized without renaming tags.
Own `.crate` assets and checksums accompany stable releases starting at `0.9.0`.
See [release qualification and recovery](docs/release-process.md) before
changing the release pipeline or handling a partially published release.

Commit prefixes and their effect on versioning:

| Prefix | Example | Version bump |
|--------|---------|-------------|
| `feat:` | `feat: add volume control` | Minor (0.1.0 → 0.2.0) |
| `fix:` | `fix: buffer overflow on flush` | Patch (0.1.0 → 0.1.1) |
| `feat!:` | `feat!: rename ap2 feature` | Major (0.1.0 → 1.0.0) |
| `docs:`, `chore:`, `ci:` | `docs: update README` | No release |

## Contribution licence

External pull request authors, commit authors, and named co-authors grant
[Apache-2.0](LICENSES/Apache-2.0.txt) rights to everyone for their own
contributions. Read the [English CLA](CONTRIBUTION-LICENSE.md) and its
[German translation](CONTRIBUTION-LICENSE.de.md). The project is distributed
under [LGPL-3.0-or-later](LICENSE).

1. Open a PR and follow the instructions in the Contribution licence workflow
   summary. Post the exact declaration as an unedited top-level comment from
   your own GitHub account. If the summary lists earlier commits, verify their
   attribution and include the listed historical grant in the same comment.
   Contact a maintainer before accepting if the list needs correction or you
   need a rights holder to authorise the grant.
2. On subsequent PRs, post the current declaration and, if you already granted
   the same historical list, add a blank line and
   `Previous historical grant: <URL of your original PR comment>`.
3. Sign off on every commit containing your material using `git commit -s`.
   Every named co-author adds a matching `Signed-off-by:` trailer. GitHub must
   link each author email to the account that posts the corresponding declaration.
4. Identify third-party and AI-assisted material, including applicable sources
   and licences. Obtain permission for employer-owned or confidential material
   before submission.

The `contribution-licence/v1` head status is required for merges to
`main`. Checks use the policy from `main` and run on PR updates, comment
creation, edits and deletions. The project owner (`metaneutrons`) is exempt
from the declaration and sign-off requirements for their own work, including
commits and co-authorship on PRs from external forks. Approved project bots
remain exempt for their own work on same-repository PRs opened by the owner
or an approved project bot. External PR authors must still declare acceptance,
and every external commit author and co-author must provide their own acceptance
and matching sign-off, even after the owner adds commits or rebases the PR.
Preserve third-party authorship and sign-offs when amending, rebasing or
squashing their contributions; retain co-author attribution when combining work.

The historical list covers GitHub-linked authors and co-authors in the Git
history reachable from [the historical baseline](https://github.com/metaneutrons/shairplay-rust/commit/ae442f087c34953db68ac63ce36af528d48f0851).
Before rollout, update the baseline SHA in the checker and this document if new
third-party contributions have landed. Contributions whose attribution is
missing from GitHub need a separately recorded declaration with their exact
PRs or commits. Contributors who do not open another PR may give the same
historical grant separately. Retain the declaration and its list.

For distributions that include Apache-2.0 contributions, include the
[Apache-2.0 licence text](LICENSES/Apache-2.0.txt) and preserve applicable
notices as required by section 4.

For the FairPlay files (`src/crypto/fairplay*.rs`, `src/crypto/fairplay_data/`) do not copy code from
`playfair`, `shairplay`, `RPiPlay`, `UxPlay` or similar projects. See [docs/fairplay-provenance.md](docs/fairplay-provenance.md).
