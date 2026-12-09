# insecure-demo (intentionally vulnerable)

**Do not deploy or copy this code.** It exists so the pipeline templates have something to find, and so you can see the
security gate fail and produce a readable summary.

| File | Planted issues |
|---|---|
| `app.py` | SQL built with string formatting, `shell=True`, `yaml.load`, TLS verification disabled, Flask debug |
| `main.tf` | Publicly readable S3 bucket without encryption or versioning; security group open to the internet on SSH |
| `Dockerfile` | Runs as root, unpinned base image, `ADD` from a URL |

Try it locally:

```bash
semgrep --config ../../semgrep-rules --sarif --output /tmp/semgrep.sarif .
checkov -d . --quiet --soft-fail --output sarif --output-file-path /tmp/checkov-out
python ../../scripts/sarif_gate.py /tmp/semgrep.sarif /tmp/checkov-out/results_sarif.sarif --fail-on high
```
