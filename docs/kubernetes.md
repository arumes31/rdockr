# Kubernetes

rdockr manages Kubernetes clusters as environments: namespaces, applications, nodes (including drain),
manifest dry runs, `kubectl describe` and a browser kubectl shell.

## Local cluster

Run rdockr inside the cluster with a service account, or set `RDOCKR_KUBECONFIG` to a kubeconfig file
mounted into the container.

## Direct remote agents

By default rdockr pins the agent's TLS certificate when you add the environment and refuses any
other certificate later. The first connection is trusted, so add agents over a network you trust.

To verify agents from the first connection on, mount a PEM bundle with their TLS issuers (or trusted
self-signed server certificates) read-only into the rdockr server and set `RDOCKR_KUBE_AGENT_CA_FILE`
to that path. The bundle then applies to **every** direct agent, in place of the pinned certificate
and `TLSSkipVerify`, and the host name or IP in the environment URL must be a subject alternative
name on the agent's certificate. An unreadable or empty bundle blocks all direct agents. rdockr reads
it for each new connection, so you can rotate it without a restart. Get the certificates through a
trusted channel, not from an unverified network response.

A self-signed server certificate must not be marked as a CA, which `openssl req -x509` does by default;
create it with `-addext basicConstraints=critical,CA:FALSE`, or issue it from a CA and put that CA in
the bundle.

Local Kubernetes environments and Edge tunnels do not use this bundle.

## kubectl shell

The shell starts a pod per user with that user's service account. Its image comes from the
`KubectlShellImage` setting, then `KUBECTL_SHELL_IMAGE`, then a built-in default.

## Tools

The image bundles `kubectl`. Point `RDOCKR_KUBECTL` at another binary if you need a different version.
