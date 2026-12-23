# rdockr agent

`rdockr agent` serves a host's Docker socket to one rdockr manager over mutual TLS.
rdockr adds the host as a normal **Docker API** environment (`tcp://host:9001`, TLS),
so stacks, the console and snapshots work as on a local socket. Docker bind-mount
source paths refer to the **agent host**, not the manager. After enrollment, test
with a harmless file on that host and verify its contents inside the test container.

## Prepare the manager certificate

Create one client certificate for the manager before starting any agents. Keep its
private key on the trusted machine used for enrollment. Set the agent's fingerprint
to the value printed below so the first connection cannot choose which client is trusted.

```sh
umask 077
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 \
  -subj /CN=rdockr-master -keyout master-key.pem -out master-cert.pem
openssl x509 -in master-cert.pem -outform DER | openssl dgst -sha256 -r
```

## Start the agent

Set the variables below before starting Compose. Use the SHA-256 index digest of
a published image verified to contain the agent changes you intend to run. The
regular publisher produces `edge` and commit tags; do not assume `latest` points
to the right build.

- `RDOCKR_AGENT_IMAGE`: full reference `ghcr.io/arumes31/rdockr@sha256:<verified-digest>`.
- `RDOCKR_MASTER_CIDR`: only the manager's source address, such as `100.64.0.20/32`.
- `RDOCKR_MASTER_FINGERPRINT`: the 64 hex digits printed above, without trailing text.

The agent sees the source address with host networking. Set the certificate SAN to
the address or name the manager actually uses to dial this agent.

Without `AGENT_MASTER_FINGERPRINT` the agent logs a warning and pins the first client
certificate that connects, so any device in the allowed networks could take that place.
Without `AGENT_ALLOW` it accepts Tailscale (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`) and
private networks (RFC 1918, ULA, loopback). `[::]:9001` falls back to `0.0.0.0:9001`
where IPv6 is disabled.

```yaml
services:
  rdockr-agent:
    image: "${RDOCKR_AGENT_IMAGE:?set the verified agent image reference}"
    command: ["rdockr", "agent"]
    network_mode: host
    user: "0"
    environment:
      AGENT_LISTEN: "[::]:9001"
      AGENT_SAN: "100.64.0.10"
      AGENT_ALLOW: "${RDOCKR_MASTER_CIDR:?set the manager source CIDR}"
      AGENT_MASTER_FINGERPRINT: "${RDOCKR_MASTER_FINGERPRINT:?set the manager certificate fingerprint}"
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
      - rdockr-agent:/data
    healthcheck:
      disable: true
    restart: unless-stopped
volumes:
  rdockr-agent:
```

## Enroll from the manager

The agent creates its server certificate on first start. Copy `/data/agent-cert.pem`
from the agent container over a trusted channel and give it to the manager as the
environment CA certificate. The manager's HTTPS certificate is separate from the
agent certificate. The upload contains both your API token and manager private key:
use the manager's trusted HTTPS endpoint, **never plain HTTP** and never disable
certificate verification. If the manager is exposed only through HTTP, first
configure a trusted HTTPS endpoint, such as a TLS reverse proxy.

```sh
# Set MANAGER_URL to your trusted HTTPS endpoint and load TOKEN without echoing it.
curl --proto '=https' --fail-with-body --silent --show-error \
  -H "Authorization: Bearer ${TOKEN:?set the manager API token}" \
  -F Name=host1 -F EndpointCreationType=1 -F URL=tcp://100.64.0.10:9001 -F TLS=true \
  -F TLSCACertFile=@agent-cert.pem -F TLSCertFile=@master-cert.pem \
  -F TLSKeyFile=@master-key.pem "${MANAGER_URL:?set the manager HTTPS URL}/api/endpoints"
```

For key rotation, follow a deliberate re-pairing process on the intended agent:
replace the pinned fingerprint and remove the old `/data/master.pin` while the
agent is stopped, then restart it before reconnecting.
