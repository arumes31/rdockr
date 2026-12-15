# Edge agents

Edge environments manage hosts that cannot be reached from rdockr, for example behind NAT.
The agent connects out to rdockr; rdockr never connects in.

1. Publish port 8000 next to 9000.
2. In **Environments**, add an Edge environment. rdockr creates an Edge key that holds its URL and
   the tunnel server fingerprint.
3. Start an agent on the remote host with that key.

The agent polls `GET /api/endpoints/{id}/edge/status`. When rdockr needs it, the poll answers with a
port and credentials encrypted with the agent's Edge ID. The agent then opens an SSH reverse tunnel to
port 8000, and rdockr sends Docker API calls through it. The tunnel binds to loopback inside rdockr only.

## Limits

rdockr uses its own agent headers and protocol names. No agent image is published in this repository yet.
Not supported yet: exec/attach over Edge, stack deploys on Edge environments, edge stacks and jobs, and
Kubernetes over Edge.
