# GitOps

A stack can come from a git repository instead of a pasted compose file. The web UI has no repository
form yet; use the API (log in with `POST /api/auth` and send the token as `Authorization: Bearer`).

| Call | Does |
| --- | --- |
| `POST /api/stacks/create/standalone/repository?endpointId=<id>` | Clone the repository and run `docker compose up`. |
| `POST /api/stacks/{id}/git` | Change URL, reference, credentials or auto-update settings. |
| `PUT /api/stacks/{id}/git/redeploy` | Pull and redeploy now. |
| `POST /api/stacks/webhooks/<uuid>` | Pull and redeploy; no login, for CI or git hosts. |

The webhook UUID is the credential. Treat the URL as a secret and change it if it leaks.
Git passwords are stored apart from the stack and never returned.

Requirements: `git` and the Docker CLI with the compose plugin. The image bundles both.
