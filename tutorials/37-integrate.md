# 37 · Integrate: Cordon in a project, its pipeline and its organisation, with one command

> **For Cordon 0.7.0.** Using another version? Open the tutorials at its tag: `https://github.com/cordonscan/cordon/tree/v<version>/tutorials`. `cordon-scanner --help` prints the link for the version you have installed.

<!-- card
level: Intermediate
needs: The scanner installed (tutorial 01)
needs: A project folder or repository to scan
learned: See what cordon-scanner integrate would write, then write it
learned: Choose how strict, and every place Cordon can sit
learned: Open it as a pull request in one repository or hundreds
-->

Tutorials 30 to 36 show each place Cordon can sit, by hand. `cordon-scanner integrate` does it for
you: it reads the project, shows what it would write, and on `--write` writes every file with a
comment on each line saying what it does and why. A rerun changes nothing; an edit you make inside
Cordon's block is reported, never overwritten; `integrate remove` puts every file back exactly as it
was.

```
  ┌─ cordon-scanner integrate ───────────────────────────────────────────┐
  │ ┌─ 1  IT READS ────────────────────────────────────────────────────┐ │
  │ │ ecosystems per directory, CI system, agents, Dockerfiles,        │ │
  │ │ Makefiles, dev containers, the default branch                    │ │
  │ └──────────────────────────────────────────────────────────────────┘ │
  │ ┌─ 2  THE PLAN ────────────────────────────────────────────────────┐ │
  │ │ nothing written; --explain gives every line and its reason       │ │
  │ └──────────────────────────────────────────────────────────────────┘ │
  │ ┌─ 3  APPLY IT ────────────────────────────────────────────────────┐ │
  │ │ ┌─ --write ──────┐  ┌─ --open-pr ────┐  ┌─ --repos org:acme ───┐ │ │
  │ │ │ files in place │  │ a pull request │  │ a pull request in    │ │ │
  │ │ │                │  │                │  │ every repository     │ │ │
  │ │ └────────────────┘  └────────────────┘  └──────────────────────┘ │ │
  │ └──────────────────────────────────────────────────────────────────┘ │
  │ ┌─ 4  integrate check ─────────────────────────────────────────────┐ │
  │ │ each piece working, or the fix                                   │ │
  │ └──────────────────────────────────────────────────────────────────┘ │
  └──────────────────────────────────────────────────────────────────────┘
```

## Level 1: see what it would do

```
  ┌─ LEVEL 1: SEE WHAT IT WOULD DO ───┐
  │ cordon-scanner integrate          │
  └───────────────────────────────────┘
```

```
  ┌─ LEVEL 1: SEE WHAT IT WOULD DO ────────────────────────────────────────────────────────────────────────────────────────────────────────────┐
  │ found: npm (1 directory), pypi (1 directory), image (1 directory)                                                                          │
  │ CI: github                                                                                                                                 │
  │ scanner pinned: 0.8.0                                                                                                                      │
  │                                                                                                                                            │
  │ create          .cordon/scanner-pin.txt  (the scanner release every job installs, pinned by file hash)                                     │
  │ create          .github/workflows/cordon.yml  (the github scan job)                                                                        │
  │ create          cordon.yaml  (the scan's settings, shared by CI, hooks and developers)                                                     │
  │ create          .pre-commit-config.yaml  (the git hooks)                                                                                   │
  │ create          .cordon/bin/scan.sh  (the scan, defined once for hooks and developers)                                                     │
  │ create          .cordon/bin/scan-image.sh  (a built container image, scanned layer by layer)                                               │
  │ create          .cordon/bin/reports.sh  (a release's SBOMs, AI-BOM and records)                                                            │
  │ create          INTEGRATION.md  (what was set up, how to tighten it, how to read results and how to undo it)                               │
  │ install step    web: cordon-scanner npm ci                                                                                                 │
  │ install step    api: cordon-scanner uv sync --frozen                                                                                       │
  │ by hand         api/Dockerfile:2: change `RUN pip install -r requirements.txt` to `RUN cordon-scanner pip install -r requirements.txt` ... │
  │                                                                                                                                            │
  │ Nothing written. --explain shows every line's purpose; --write writes the files.                                                           │
  └────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────┘
```

```
  ┌─ NOTE ────────────────────────────────────────────────────────────────────────────────┐
  │ Nothing is written and nothing is sent anywhere. --explain prints each generated line │
  │ with the sentence that explains it; --format json prints the plan for a script.       │
  └───────────────────────────────────────────────────────────────────────────────────────┘
```

## Level 2: write it, read it, commit it

```
  ┌─ LEVEL 2: WRITE IT, READ IT, COMMIT IT ─────┐
  │ cordon-scanner integrate --write            │
  │ cordon-scanner integrate check              │
  │ git add -A && git commit -m "Set up Cordon" │
  └─────────────────────────────────────────────┘
```

```
  ┌─ NOTE ───────────────────────────────────────────────────────────────────────────────────┐
  │ INTEGRATION.md is the record for your team: what runs, how strict it is, how to read the │
  │ results, the steps a person has to do (an exact line to change in a Dockerfile, a        │
  │ required check to switch on), a CODEOWNERS line so changes to the setup need the         │
  │ security team's review, and how to undo it.                                              │
  └──────────────────────────────────────────────────────────────────────────────────────────┘
```

## What it writes, and why each part is there

| File | What it does |
|---|---|
| `.cordon/scanner-pin.txt` | The exact scanner release, with the sha256 of every file PyPI publishes for it. pip installs nothing whose hash is not listed. |
| The CI job (`.github/workflows/cordon.yml`, `.gitlab-ci.yml`, `.azure-pipelines/cordon.yml`, `bitbucket-pipelines.yml`, `.circleci/config.yml`, `.buildkite/cordon.yml`, `Jenkinsfile.cordon`) | Installs the scanner by hash, proves it is Cordon's signed release (`verify --online`), refreshes the advisories, checks the guard manifest, scans every tracked file and the whole git history, reviews each dependency change on a pull request, runs every install through Cordon, keeps the results and an audit log, writes the release's records on the default branch, and runs again every night. |
| `.pre-commit-config.yaml` | A scan of what is staged (only critical findings stop a commit) and of the whole tree before a push. |
| `.cordon/bin/scan.sh` | The scan defined once: the hooks and a developer's own runs call it, and it refuses a scanner other than the pinned release. |
| `.cordon/bin/scan-image.sh IMAGE` | A built image, every layer, nothing run; a finding at or above the threshold fails, an incomplete image scan is a printed warning. |
| `.cordon/bin/reports.sh DIR` | CycloneDX SBOM with vulnerabilities, SPDX SBOM, AI bill of materials, inventory, dependency graph, configuration and intel age: the records the EU Cyber Resilience Act asks a manufacturer to keep. |
| `cordon.yaml` | One settings file read by CI, the hooks and developers, so they cannot drift. Written only when the project has none. |
| `INTEGRATION.md` | The explanation, the steps by hand, and how to undo it. |

```
  ┌─ NOTE ──────────────────────────────────────────────────────────────────────────────────┐
  │ The CI job is hardened the way Cordon's own repositories are: every action pinned to a  │
  │ commit, no permission by default and only what the job needs, pull_request and never    │
  │ pull_request_target, the checkout keeps no token, a hung scan times out, a newer push   │
  │ cancels an older run, and the upload to Cordon Cloud uses the job's own identity token, │
  │ never a stored secret.                                                                  │
  └─────────────────────────────────────────────────────────────────────────────────────────┘
```

## Level 3: how strict

```
  ┌─ LEVEL 3: HOW STRICT ──────────────────────────────────────────┐
  │ cordon-scanner integrate --mode warn --write                   │
  │ cordon-scanner integrate --mode block --fail-on medium --write │
  └────────────────────────────────────────────────────────────────┘
```

| Mode | What fails the job |
|---|---|
| `watch` (the start) | Only a critical finding: known malware, a live secret. Everything else is reported. |
| `warn` | Anything at the threshold (`--fail-on`, high by default); not a required check yet. |
| `block` | The same, and `INTEGRATION.md` names the setting that makes it a required check on your code host. |

```
  ┌─ NOTE ───────────────────────────────────────────────────────────────────────────────┐
  │ No mode lets known malware through. Installs still run when the scan fails, so every │
  │ install is checked and in the log; the job fails at the end.                         │
  └──────────────────────────────────────────────────────────────────────────────────────┘
```

## Level 4: every place Cordon can sit

```
  ┌─ NOTE ────────────────────────────────────────────────────────────────────┐
  │ Name what to set up, or nothing for everything the project shows it uses. │
  └───────────────────────────────────────────────────────────────────────────┘
```

```
  ┌─ LEVEL 4: EVERY PLACE CORDON CAN SIT ──────────────────────────────────────────────────────────────────────┐
  │ cordon-scanner integrate ci github             # or gitlab, azure, bitbucket, circleci, buildkite, jenkins │
  │ cordon-scanner integrate javascript python     # a language, or an ecosystem id (npm, pypi, maven, ...)    │
  │ cordon-scanner integrate hooks                 # the git hooks                                             │
  │ cordon-scanner integrate agent claude-code     # or cursor, gemini-cli                                     │
  │ cordon-scanner integrate firewall --firewall-url https://firewall.example.internal                         │
  │ cordon-scanner integrate deploy ci             # or kubernetes, argo, flux                                 │
  │ cordon-scanner integrate organisation          # the scan required on every repository                     │
  │ cordon-scanner integrate docker                # install lines in Dockerfiles, dev containers, Makefiles   │
  │ cordon-scanner integrate cloud                 # results to Cordon Cloud                                   │
  └────────────────────────────────────────────────────────────────────────────────────────────────────────────┘
```

- **Installs.** Each directory's lockfile decides the command: `npm ci`, `pnpm install --frozen-lockfile`,
  `yarn install --immutable` (Yarn 2 and later) or `--frozen-lockfile` (Yarn 1), `uv sync --frozen`,
  `poetry install`, `pip install --require-hashes` when the requirements carry hashes (plain `pip
  install` otherwise, with how to add them), `cargo fetch --locked`, `go mod download`, `bundler
  install`, `dotnet restore --locked-mode`, `composer install`, `mvn dependency:resolve`, `dart pub get`,
  `mix deps.get`, `terraform init -backend=false`, `helm dependency build`, `ansible-galaxy install`.
  Every one goes through Cordon's install guard (tutorial 34). An ecosystem with no guarded installer
  says so and why; members of an npm, pnpm, Yarn, uv or Cargo workspace are covered by the root's
  install.
- **Agents.** Claude Code, Cursor and Gemini CLI ask Cordon before running a command; no answer is a
  deny. An existing settings file is never rewritten: the exact text to merge is given instead.
- **Firewall.** Every package manager the firewall fronts fetches through it and nothing else. The
  client token is never in a file: `.cordon/firewall/env.sh` stops when `CORDON_FIREWALL_TOKEN` is not
  set, and the CI job takes it from the CI's secret store.
- **Deploys.** `.cordon/deploy/verify.sh` asks the deploy gate before a release goes out; no answer is
  a no. Cluster gates are connected in Cordon Cloud (Control, Policy, Deploys and clusters).
- **Organisation.** A GitHub ruleset that requires the workflow on every repository, or a GitLab
  compliance pipeline.

## Level 5: as a pull request, in one repository or hundreds

```
  ┌─ LEVEL 5: AS A PULL REQUEST, IN ONE REPOSITORY OR HUNDREDS ───────────────────────┐
  │ GITHUB_TOKEN=... cordon-scanner integrate --open-pr                               │
  │ GITHUB_TOKEN=... cordon-scanner integrate --repos org:acme                        │
  │ GITLAB_TOKEN=... cordon-scanner integrate --repos group:platform                  │
  │ cordon-scanner integrate --repos @repositories.txt      # one owner/name per line │
  └───────────────────────────────────────────────────────────────────────────────────┘
```

```
  ┌─ NOTE ─────────────────────────────────────────────────────────────────────────────────┐
  │ Each repository is cloned shallowly, read (never run: git runs hardened, with no hooks │
  │ or filters), planned, committed on cordon/integrate and opened as a pull request with  │
  │ INTEGRATION.md as its description. A repository already integrated is skipped; forks,  │
  │ archived and empty repositories are left out; a second run updates the open pull       │
  │ request. Progress is kept in .cordon-rollout.json, so an interrupted rollout resumes.  │
  │ The code host's rate limits are waited out. The token reaches git as a header in the   │
  │ environment, never on a command line, and only the code host the remote names sees it. │
  └────────────────────────────────────────────────────────────────────────────────────────┘
```

## Level 6: the organisation's own profile

```
  ┌─ NOTE ───────────────────────────────────────────────────────────────────────────────┐
  │ A security team publishes one approved setup (mode, threshold, CI, places, firewall, │
  │ PyPI mirror, runner) in Cordon Cloud, signed with the organisation's policy key.     │
  └──────────────────────────────────────────────────────────────────────────────────────┘
```

```
  ┌─ LEVEL 6: THE ORGANISATION'S OWN PROFILE ───────────────────────────────────────────┐
  │ export CORDON_POLICY_KEYS="org-key:5c1f...e9"                                       │
  │ cordon-scanner integrate --profile org --write          # fetched from Cordon Cloud │
  │ cordon-scanner integrate --profile profile.json --write # or a file                 │
  └─────────────────────────────────────────────────────────────────────────────────────┘
```

```
  ┌─ NOTE ─────────────────────────────────────────────────────────────────────────────────┐
  │ A profile that is not signed by a pinned key is refused, never used. A run may be      │
  │ stricter than the profile, never weaker: --mode watch against a profile that says warn │
  │ is refused. With a profile and an upload, the scan also applies the organisation's     │
  │ signed policy (--cloud-policy).                                                        │
  └────────────────────────────────────────────────────────────────────────────────────────┘
```

## Level 7: air-gapped, proxied, other runners

```
  ┌─ LEVEL 7: AIR-GAPPED, PROXIED, OTHER RUNNERS ───────────────────────────────┐
  │ cordon-scanner integrate --pip-index https://pypi.mirror.internal/simple/ \ │
  │                          --intel-bundle /media/cordon/0.8.0 --write         │
  │ cordon-scanner integrate --runner windows --write                           │
  │ cordon-scanner integrate --no-network --pin-file requirements.txt --write   │
  └─────────────────────────────────────────────────────────────────────────────┘
```

```
  ┌─ NOTE ───────────────────────────────────────────────────────────────────────────────────┐
  │ The scanner installs from your mirror, the advisories come from the carried, signed      │
  │ bundle, and the scan runs offline. Windows and macOS runners run every step in bash.     │
  │ --no-network keeps integrate itself from reading anything (by default it reads the       │
  │ hashes of its own release from pypi.org when the copy it carries is older; nothing about │
  │ the project is sent).                                                                    │
  └──────────────────────────────────────────────────────────────────────────────────────────┘
```

## The edge cases it handles

- A file of yours where Cordon would write its own (`.github/workflows/cordon.yml`): never merged
  into; Cordon's job goes beside it, and the plan says so.
- A file that is one shared definition (`bitbucket-pipelines.yml`, `.circleci/config.yml`): the job is
  written beside it with the exact merge step, never spliced into your YAML.
- A GitLab pipeline that declares stages without `test`: the job runs in `.pre`, which every pipeline
  has, so it never makes yours invalid.
- A symbolic link where Cordon would write (`.npmrc` pointing at your home folder): refused.
- A directory name with a space is quoted; one with shell characters gets no install step.
- Windows line endings: Cordon's block uses them too, and removal restores the file byte for byte.
- A default branch called `master`, or anything your remote records.
- A pinned scanner older than a feature: that feature is not written (an agent hook calling a command
  the scanner lacks would make the agent refuse everything), and the plan says which release it needs.

## Undo

```
  ┌─ UNDO ────────────────────────────────────────────────────────────────────────────────────────────────────┐
  │ cordon-scanner integrate remove           # what it would take out                                        │
  │ cordon-scanner integrate remove --write   # every block out, every file as it was; Cordon's files deleted │
  └───────────────────────────────────────────────────────────────────────────────────────────────────────────┘
```

## Troubleshooting

| You see | Do |
|---|---|
| `Cordon's block was edited by hand in ...` | Read the edit, then `--write --force` to restore Cordon's block. |
| `no CI system found in this project` | Name one: `integrate ci github`. |
| `uploading from Azure, CircleCI or Buildkite needs --organization` | Those CIs cannot prove which Cordon organisation they belong to: pass `--organization <id>`. |
| `the profile is not signed by a pinned policy key` | Set `CORDON_POLICY_KEYS` to your organisation's policy key. |
| `integrate check` says the hooks are not installed | `pre-commit install --hook-type pre-commit --hook-type pre-push`. |
| The guard step fails in CI | A guarded file changed without `.cordon-guard.sha256`: review it, then `cordon-scanner guard update` in the same commit. |

That is the last implementation tutorial. The developer side is in
[01 · First scan](01-first-scan.md), an organisation's rollout in
[35 · Rolling out](35-rolling-out.md), and tutorials 24 to 28 are the reference.
