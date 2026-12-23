# Edge agents

Edge environments manage hosts that cannot be reached from rdockr, for example behind NAT.
The agent connects out to rdockr; rdockr never connects in.

1. Publish port 8000 next to 9000.
2. Create an Edge environment with `POST /api/endpoints` (multipart form): `Name`,
   `EndpointCreationType=4`, `URL` (rdockr's own `https://` address, for example behind a TLS proxy)
   and `ContainerEngine=docker`. Leave `ContainerEngine` empty only for a Kubernetes agent; an agent of
   the other kind is refused. The response holds an Edge key with that URL and the tunnel server
   fingerprint.
3. As an administrator, issue the environment credential with
   `POST /api/endpoints/{id}/edge/credential` over HTTPS. Store its returned `Credential` securely;
   it is shown in this response only. Provision it on the associated agent separately from the Edge key.
4. Configure the agent to poll over HTTPS with `Authorization: Bearer <Credential>` and its own
   `X-RdockrAgent-EdgeID`. After the first authenticated check-in, approve the device as before.

The Edge ID is not a login credential. Every status poll requires the environment-specific
credential. When a tunnel is required, the authenticated and trusted agent receives the
temporary connection configuration and opens an SSH reverse tunnel to port 8000.

**Upgrade and rotation:** Older agents that cannot send the new authorization header cannot
check in. Update them before rollout and provision a credential for each environment. Recreate
environments whose Edge key was made for an `http://` URL, or the credential travels unencrypted. Credential
rotation invalidates the previous credential, closes its tunnel and clears its device trust;
check the re-enrolled device identity and approve it again. Never put the credential in a URL,
forwarding logs, or the Edge key. Treat backups containing enrollment state as sensitive.

## Limits

rdockr uses its own agent headers and protocol names. No agent image is published in this repository yet.
Not supported yet: exec/attach over Edge, stack deploys on Edge environments, edge stacks and jobs, and
Kubernetes over Edge.
