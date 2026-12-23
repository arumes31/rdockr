# Configuration

All settings are environment variables. Most deployments need none of them.

| Variable | Default | Purpose |
| --- | --- | --- |
| `RDOCKR_ADDR` | `0.0.0.0:9000` | Listen address of the UI and API. |
| `RDOCKR_DATA` | `/data` in the image | Data directory: database, TLS files, stack files, git checkouts. |
| `RDOCKR_PUBLIC` | `/public` in the image | Directory of the web UI files. |
| `RDOCKR_TEMPLATES_URL` | built-in list | URL of an app templates JSON file. The `TemplatesURL` setting wins over it. |
| `RDOCKR_KUBECONFIG` | unset | Kubeconfig for the local Kubernetes environment. Without it rdockr uses the in-cluster service account. |
| `RDOCKR_KUBE_AGENT_CA_FILE` | unset | PEM trust bundle that direct remote Kubernetes agents must chain to. When set, it replaces fingerprint pinning and `TLSSkipVerify`. Does not affect in-cluster or Edge environments. |
| `RDOCKR_KUBECTL` | `kubectl` | kubectl binary. The image bundles one. |
| `KUBECTL_SHELL_IMAGE` | built-in default | Image of the browser kubectl shell pod. The `KubectlShellImage` setting wins over it. |

## Ports

| Port | Use |
| --- | --- |
| 9000 | Web UI and API |
| 8000 | Edge agent tunnel. Expose it only if you use Edge agents. |

## Data

Everything lives in `RDOCKR_DATA`: `rdockr.db` (SQLite), the JWT secret, TLS certificates of remote
environments (never returned by the API) and stack files. Back it up with **Settings > Backup & restore**
or `POST /api/backup`.
