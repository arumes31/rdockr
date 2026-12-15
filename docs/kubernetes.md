# Kubernetes

rdockr manages Kubernetes clusters as environments: namespaces, applications, nodes (including drain),
manifest dry runs, `kubectl describe` and a browser kubectl shell.

## Local cluster

Run rdockr inside the cluster with a service account, or set `RDOCKR_KUBECONFIG` to a kubeconfig file
mounted into the container.

## kubectl shell

The shell starts a pod per user with that user's service account. Its image comes from the
`KubectlShellImage` setting, then `KUBECTL_SHELL_IMAGE`, then a built-in default.

## Tools

The image bundles `kubectl`. Point `RDOCKR_KUBECTL` at another binary if you need a different version.
