# Kubernetes

rdockr manages Kubernetes clusters as environments: namespaces, applications, nodes (including drain),
manifest dry runs, `kubectl describe` and a browser kubectl shell.

## Local cluster

Run rdockr inside the cluster with a service account, or set `RDOCKR_KUBECONFIG` to a kubeconfig file
mounted into the container.

## Direct remote agents

Before using or upgrading a deployment with direct Kubernetes agents, obtain their TLS issuers
(or trusted self-signed server certificates) through your normal administrator channel. Mount
their PEM bundle read-only into the rdockr server and set `RDOCKR_KUBE_AGENT_CA_FILE` to that path.
The endpoint hostname or IP must be a subject alternative name on the server certificate. Do
not copy a certificate from an unverified network response or disable certificate checks.

Without a usable bundle, direct agent discovery and requests fail closed. Existing endpoints need
no recreation after provisioning trust: the server reads the bundle for each new direct
connection. During an authorized certificate rotation, replace the bundle atomically and retain
old issuer certificates only as long as needed for migration. Local Kubernetes and separately
authenticated Edge tunnels do not use this bundle.

## kubectl shell

The shell starts a pod per user with that user's service account. Its image comes from the
`KubectlShellImage` setting, then `KUBECTL_SHELL_IMAGE`, then a built-in default.

## Tools

The image bundles `kubectl`. Point `RDOCKR_KUBECTL` at another binary if you need a different version.
