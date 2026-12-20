Main project: https://github.com/slfguardian/package-guard

# slf-package-guard — CLI for every CI system

Supply-chain check for **npm** and **PyPI** dependencies that works on GitLab, Bitbucket, Jenkins, CircleCI and pre-commit — not only GitHub. It calls the SLF Guardian Package Guard API (`POST https://slfguardian.com/v1/package`); no code of yours is sent, only package names and versions.

Zero runtime dependencies. Node >= 20.

Product page, plans and GitHub Action: **https://slfguardian.com/package-guard**

## Install / run

```bash
# one-off (CI)
npx -y slf-package-guard@1 check --base origin/main

# global
npm i -g slf-package-guard
slf-package-guard check
```

CI needs an API key in `SLF_GUARDIAN_API_KEY` (same name as the GitHub Action secret). Get a free key (500 checks/month):

```bash
curl -s -X POST https://slfguardian.com/v1/keys
```

Without a key the CLI prints one warning line and exits 0 (it never breaks a build on billing).

## 1-minute GitLab example

```yaml
# .gitlab-ci.yml
stages: [security]
package-guard:
  stage: security
  image: node:22
  variables:
    SLF_GUARDIAN_API_KEY: $SLF_GUARDIAN_API_KEY   # set in GitLab CI/CD variables (masked)
  script:
    - npx -y slf-package-guard@1 check --base "origin/$CI_MERGE_REQUEST_TARGET_BRANCH_NAME" --format json --output package-guard.json
  artifacts:
    when: always
    paths: [package-guard.json]
```

More ready-to-copy files in [`examples/`](examples/): `gitlab-ci.yml`, `bitbucket-pipelines.yml`, `Jenkinsfile`, `circleci-config.yml`. For pre-commit see `.pre-commit-hooks.yaml` in the repo root.

## Commands and options

```
slf-package-guard check [options]
```

| Option | Meaning |
|---|---|
| `--base <git-ref>` | only dependencies added or version-changed vs `<git-ref>` (uses `git diff` + `git show`); CI mode |
| `--fail-on block\|review\|warn\|never` | exit 1 when a verdict reaches this level (default `block`, or policy `failOn`) |
| `--format text\|json\|sarif\|cyclonedx` | output format (default `text`) |
| `--output <file>` | write the report to a file |
| `--max <n>` | maximum packages to check (default 200) |
| `--api-url <url>` | API base URL (default `https://slfguardian.com`; hidden option for tests) |
| `-h, --help`, `-v, --version` | help / version |

Manifests: `package.json` (dependencies, devDependencies, optionalDependencies, peerDependencies), `requirements*.txt`, `pyproject.toml`, `Pipfile`. Exact manifest parsing and verdict ranking (`pass < warn < review < block`) are the same as the GitHub Action.

## Policy file (optional)

`.slf-package-guard.json` in the repo root:

```json
{ "allow": ["name", "npm:name@1.2.3"], "deny": ["name"], "failOn": "review", "minReleaseAgeDays": 7 }
```

- `allow` — skip the package (shown as "allowed by policy", not sent to the API).
- `deny` — force verdict `block` (flag `policy_deny`).
- `failOn` — default `--fail-on` when the flag is not given.
- `minReleaseAgeDays` — raise a new version to `review` if its release date is younger than N days (applied only when the API result contains a release date field).
- Unknown keys → exit 2.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | ok, or fail-open (no key, API/network error — one warning line on stderr) |
| 1 | a package verdict reached `--fail-on` |
| 2 | usage / configuration / policy file error |

## Formats

- `text` — table `PACKAGE  VERSION  VERDICT  NOTES` + summary line.
- `json` — raw API results enriched with file/line.
- `sarif` (2.1.0) — one result per non-pass package at its manifest file and line (GitHub code scanning, GitLab SAST).
- `cyclonedx` (1.5 JSON) — SBOM of the checked dependencies with `slfguardian:verdict` and `slfguardian:flags` properties.

## Pricing (same as the GitHub Action)

Free: 500 checks/month. Starter: $9/month = 2,000 checks. Team: $19/month = 10,000 checks. Each API call checks up to 20 packages and uses 1 credit.

Each product has its own monthly quota of checks. One API key can be used with Package Guard, SLF Guardian check, and the Security API / MCP server.

- Product page and plans: https://slfguardian.com/package-guard
- Starter subscription: https://buy.polar.sh/polar_cl_HrAM4nYxKI1GIO4cCxioS6yPQVaPfHAQ2UNGB4P5xaC
- Team subscription: https://buy.polar.sh/polar_cl_nvGicOsZUjkHvuWJ5ZRe5IHUa8XXsosIMmpL713ZAEc

## Privacy

Only package names and versions are sent to the API, never your code, manifests, environment variables or secrets.

## Terms, privacy and refunds

SLF Guardian · [slfguardian.com](https://slfguardian.com) · team@slfguardian.com. Paid plans are processed by [Polar](https://polar.sh) as merchant of record. Read the [Terms of Service](https://slfguardian.com/terms), [Privacy Policy](https://slfguardian.com/privacy) and [Refund & Cancellation Policy](https://slfguardian.com/refund) (14-day refund on the first paid charge, cancel any time from the Polar customer portal). Contact: team@slfguardian.com or https://slfguardian.com/contact.

## GitHub Action

For pull requests on GitHub use the Action: https://github.com/slfguardian/package-guard

## Tests

```bash
npm test           # unit tests with a mock API server, no live calls
LIVE=1 npm test    # adds one optional live smoke test (uses a free key, <= 20 live checks)
```
