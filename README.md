# DevSecOps Pipeline Templates

[![CI](https://github.com/daveruiz-sec/devsecops-pipeline-templates/actions/workflows/ci.yml/badge.svg)](https://github.com/daveruiz-sec/devsecops-pipeline-templates/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Reusable GitHub Actions workflows that add **SAST, dependency (SCA), IaC and secret scanning** to any repository, with one
consistent, readable **security gate** and **expiring exceptions** instead of permanent ignore-lists.

| Workflow | Tool | Catches |
|---|---|---|
| `reusable-semgrep.yml` | Semgrep (pinned) | Code flaws (OWASP Top 10 packs plus custom rules in `semgrep-rules/`) |
| `reusable-sca-trivy.yml` | Trivy | Vulnerable dependencies in lockfiles |
| `reusable-iac-checkov.yml` | Checkov | Terraform, CloudFormation, Dockerfile, Kubernetes and Actions misconfigurations |
| `reusable-secrets-gitleaks.yml` | Gitleaks | Secrets in full git history (redacted output) |
| `reusable-dependency-review.yml` | GitHub dependency review | Risky dependency changes and licenses in pull requests |

## Use it

Copy [`examples/caller-workflow.yml`](examples/caller-workflow.yml) to `.github/workflows/security.yml`. Replace `@main`
with a full commit SHA after reviewing this repository.

## Design choices

* **Least privilege:** `contents: read` by default. Jobs that can upload SARIF also have `security-events: write`.
  Checkout uses `persist-credentials: false`.
* **Pinned everything:** third-party actions by full commit SHA, the in-repo gate with `$/` so it stays on the same
  commit as the workflow, scanners by version. Dependabot keeps the GitHub Actions pins current.
* **Inputs never interpolated into scripts:** passed through `env:` to avoid workflow script injection.
* **One gate for all tools:** [`scripts/sarif_gate.py`](scripts/sarif_gate.py) normalizes SARIF severity, applies
  `.security-exceptions.json` (each entry needs a reason and an expiry; expired exceptions fail the build), and writes a
  Markdown summary to the job page. See [`examples/security-exceptions.example.json`](examples/security-exceptions.example.json).
* **Custom Semgrep rules with unit tests** in [`semgrep-rules/`](semgrep-rules) (subprocess `shell=True`, disabled TLS
  verification, unsafe YAML load, public S3 ACLs, SQL string building, Actions script injection).
* **Checkov severity:** SARIF includes `security-severity` when a check defines one, and the gate uses that score.
  Checks with no severity are reported as medium. `blocking-checks` forces specific IDs to high so they still fail
  at `fail-on: high`.

## Try it on the demo

`examples/insecure-demo/` is intentionally vulnerable. See its README for the local commands.

## Tests

```bash
pip install pytest ruff yamllint && pytest && ruff check . && yamllint .
pip install semgrep==1.188.0 && semgrep --metrics=off --test semgrep-rules
```

`actionlint` 1.7.12 does not parse the `$/` syntax yet. Run it with
`-ignore 'specifying action "\$/'` until a release that understands same-repository references.

## Limitations

Trivy and Gitleaks run from versioned container tags; override the version input with an image digest for a stronger pin.
The `$/` gate reference needs Actions runner 2.336.0 or newer (current GitHub-hosted runners) and is not available on
GitHub Enterprise Server. Registry Semgrep packs need network access. SARIF upload to code scanning needs GitHub
Advanced Security on private repositories.

## License

[MIT](LICENSE)
