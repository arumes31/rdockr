# rdockr — a Docker, Swarm and Kubernetes management server in Rust

Roadmap of rdockr: a Rust server with its own web UI and agent protocol for managing Docker,
Swarm and Kubernetes environments.

## Stack
- axum + tokio (HTTP), bollard / raw hyper over the Docker socket (Docker proxy)
- rusqlite (bundled) for users, endpoints, settings, stacks
- jsonwebtoken + bcrypt password hashes
- Tests and tools run in Docker (rust image), per repo rules

## Phase 0 — Groundwork
- [x] 0.1 Plan (this file)
- [x] 0.2 git init, branch, `.gitignore` (incl. `graphify-out/`), Cargo workspace
- [x] 0.3 docker-compose for local runs
- [x] 0.4 CI: fmt, clippy, test (GitHub Actions)

## Phase 2 — MVP slice
- [x] 2.1 System: `GET /api/status`, `/api/system/status`, `/api/settings/public`
- [x] 2.2 Init + auth: `POST /api/users/admin/init`, `GET /api/users/admin/check`,
      `POST /api/auth`, `POST /api/auth/logout`, JWT middleware
- [x] 2.3 Users: `GET /api/users/me`, `GET /api/users/{id}`
- [x] 2.4 Endpoints: CRUD on `/api/endpoints` (types 1 unix/tcp+TLS, 2 agent, 4 Edge, 5 local k8s, 6 k8s agent)
- [x] 2.5 Docker proxy: `/api/endpoints/{id}/docker/*` → Docker socket (incl. attach/exec
      websocket `/api/websocket/exec`)
- [x] 2.6 Stacks (compose): list/create/start/stop/delete via `docker compose`

## Phase 3 — Multi-user
- [x] 3.1 Users CRUD, teams, team memberships
- [x] 3.2 RBAC: endpoint/resource access, resource controls (`/api/resource_controls`)
- [x] 3.3 Settings (auth method, session lifetime), password rules

## Phase 4 — Ops features
- [x] 4.1 Registries + registry auth passthrough to image pulls
- [x] 4.2 App templates (`/api/templates`), custom templates
- [x] 4.3 Backup/restore of the database
- [x] 4.4 Remote Docker endpoints (TCP + TLS), endpoint groups, tags
- [x] 4.5 GitOps stacks (git clone + redeploy) — verified in the image against dind + a smart-http git server: create from repository, `POST /git` settings, `PUT /git/redeploy`, webhook (204, deploys only on a new commit), stop/start/delete; no polling interval

## Phase 5 — Orchestrators (largest, last)
- [x] 5.1 Swarm (services, tasks, configs, secrets, swarm stacks)
- [x] 5.2 Edge agent tunnel protocol: Edge env creation (type 4/7, EdgeKey with the tunnel server
      fingerprint) and agent poll `GET /api/endpoints/{id}/edge/status`; chisel-compatible tunnel
      server on :8000 (`src/tunnel.rs`, SSH over websocket via a vendored, lightly patched russh in
      `vendor/russh`): poll answers `REQUIRED` with port + credentials encrypted with the Edge ID,
      reverse port bound to 127.0.0.1 only, Docker proxy for type 4 goes through the tunnel with the
      agent signature headers. Tested end to end with an agent (containers/json).
      Not yet: Kubernetes Edge (type 7) proxy through the tunnel (needs the agent SA token flow),
      exec/attach websockets and stack deploys on Edge envs, edge stacks/jobs in the poll, settings
      EnforceEdgeID / TrustOnFirstConnect, edge groups, initial snapshot on first connect.
- [x] 5.3 Kubernetes endpoints. Done (checked on k3s): local type 5 (in-cluster
      service account, or `RDOCKR_KUBECONFIG` with token / client cert / CA for running outside the
      cluster) and agent type 6 (`EndpointCreationType` 2 pings `/ping`; requests go to
      `https://{URL}/kubernetes` with the legacy `X-RdockrAgent-Signature/PublicKey` headers plus
      the `agentsign` request signature; key pair in `RDOCKR_DATA/rdockr.key`). Raw proxy, pod console
      `/api/websocket/pod` (v4.channel.k8s.io exec locally, relayed to the agent), and the read handlers
      the cluster screens call: namespaces[/{ns}], applications, services, ingresses, configmaps,
      secrets, persistent_volume_claims, nodes, events, version, metrics, max_resource_limits,
      ingresscontrollers, `*/count`, users helm
      repositories. Screens working: dashboard, cluster + node detail, namespaces + detail,
      applications + detail + console, services, ingresses, ConfigMaps & Secrets + detail, volumes.
      Non-admin access (checked on k3s): a per-user service account
      `rdockr-sa-user-{instanceID}-{userID}` (namespace `rdockr`, token secret, ClusterRole
      `rdockr-cr-user`) bound to `edit` per namespace from the `rdockr/rdockr-config`
      `NamespaceAccessPolicies` (written by the UI through the raw proxy; a successful PUT
      re-applies every environment user's bindings). Users without environment access get 403;
      the raw proxy, pod console and metrics act as the user's SA (agents get
      `X-RdockrAgent-SA-Token`); summaries are filtered to the user's namespaces.
      Writes: namespaces create/update/delete (+ quota `rdockr-rq-*`), `namespaces/{ns}/system`,
      `*/delete` for services, ingresses, jobs, cron_jobs, roles, role_bindings, cluster_roles,
      cluster_role_bindings, service_accounts, persistent_volumes, persistent_volume_claims,
      storage_classes; pod delete/restart; deployments/{name}/scale. Scaling, rollback and
      restart of apps go through the raw proxy. kubectl shell `/api/websocket/kubernetes-shell` (`alpine/k8s` pod
      as the caller's SA, removed on close or after 1h). Reads: storage_classes,
      persistent_volumes, roles, role_bindings, cluster_roles, cluster_role_bindings,
      service_accounts, jobs, cron_jobs, `namespaces/{ns}/resource_quotas`, namespace
      `withUnhealthyEvents` / `withResourceQuota`.
      Added and checked on k3s 1.35 as admin and non-admin on types 5, 6
      and Edge 7 (Edge agent in k3s, requests through the chisel tunnel to `/kubernetes`):
      deployments list/get/create/update/patch/delete and `{name}/rollback`; configmaps and secrets
      POST/GET/PUT/DELETE; services POST/PUT; ingresses POST/PUT and `{name}` GET;
      ingresscontrollers PUT (cluster and namespace; stored in
      `Kubernetes.Configuration.IngressClasses` with `Blocked` / `BlockedNamespaces`);
      `persistent_volume_claims/resize`, namespace PVC create/get, `persistent_volumes/reclaim_policy`
      and `{name}`, `storage_classes/{name}` and `/default`, service account `{name}` and
      `image_pull_secrets`; `pods/{name}/log`; `version.supportsPodRestart` (from `/metrics`);
      describe, `manifests/dry_run` and `nodes/{name}/drain` (bundled kubectl against a one-shot
      loopback proxy to the caller's cluster target, since kubectl sends no token over http).
      Namespace delete (raw proxy and `/namespaces` DELETE, not on dry run) also drops the
      namespace from registry `RegistryAccesses` and deletes its stacks. Endpoint access, team
      membership, team and user changes re-apply every user's RoleBindings in the background,
      remove the bindings and namespace policies of users without access, close their kubectl
      shells, and delete a deleted user's service account. The admin shell creates
      `rdockr-sa-clusteradmin` + ClusterRoleBinding `rdockr` when missing.
      Also: `dashboard`, `nodes_limits`, `rbac_enabled`, `ingressclasses`, `pods` (cluster and
      namespace), namespace `replicasets` (`?deployment=`), `volumes`, `volumes/count`, namespace
      `volumes[/{volume}]`, the deprecated PUT `/namespaces`, and `/api/kubernetes/config` (a
      kubeconfig per usable environment pointing at rdockr's proxy with a rdockr token for the
      caller, so a non-admin acts as its own service account; never a cluster credential).
      Drain leaves the agent pods out
      (`--pod-selector` negating the agent deployment's labels), evicts them last and waits up to
      3 minutes for the agent to run elsewhere. Service `TargetPort` accepts a string in the API
      payload and emits a JSON integer for numeric strings or a string for named ports.
      Shortcuts: every non-admin user is reconciled on any access change; drain's
      `--pod-selector` also skips non-agent pods that share one of the agent's labels; the
      kubeconfig has no `insecure-skip-tls-verify` (rdockr has no TLS certificate of its own).
- [x] 5.4 OAuth / LDAP auth

## Phase 6 — rdockr web UI (FortiOS-style layout)
- [x] 6.1 Shell: top bar, accordion sidebar with favourites, hash router, setup (setup token) and login
- [x] 6.2 Generic list page: faceplate, toolbar, per-column filters, grouped views, multi-select
- [x] 6.3 Docker: containers (create, inspect, logs, stats, xterm console), images (pull), volumes, networks, stacks editor, events
- [x] 6.4 Swarm, Kubernetes, templates, registries, users/teams, settings, backup pages
- [x] 6.5 Dockerfile serves `ui/`; node tests for helpers
- [x] 6.6 Per-resource access control editor, team membership editor, LDAP/OAuth forms, Kubernetes app details
      Access section on container (Access tab), volume, network, secret, config and stack pages (POST/PUT
      `/api/resource_controls`; inherited controls shown read-only); the proxy now decorates swarm
      secret/config lists too. Team page `/teams/:id` edits memberships; Access action on environments
      and groups edits the policy maps. LDAP/OAuth forms: `PUT /api/settings` takes methods 1-3 and
      LDAPSettings/OAuthSettings (secrets write-only, empty keeps the stored one).
- [x] 6.7 Streaming logs (follow=1) and an activity log backed by the API
      Logs read the `follow=1` body as a stream (split frames handled by `logStream`). Activity log `GET /api/rdockr/activity`
      (admin): logins, failed logins, logouts and every mutating API call (no bodies, last 1000).

Each phase: branch → implement with tests → PR → review → merge.
