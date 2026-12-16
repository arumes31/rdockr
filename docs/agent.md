# rdockr agent

`rdockr agent` (same image) serves a host's Docker socket to one rdockr server over mutual TLS.
rdockr adds the host as a normal **Docker API** environment (`tcp://host:9001`, TLS), so stacks,
the console and snapshots work as on a local socket.

- **Network:** only clients from Tailscale (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`) and private
  networks (RFC 1918, ULA, loopback) are accepted. Override with `AGENT_ALLOW` (comma-separated CIDRs).
  Run it with `network_mode: host` so the agent sees real client addresses.
- **Master lock:** the first client certificate that connects is pinned in `/data/master.pin`; every
  other certificate is refused. Set `AGENT_MASTER_FINGERPRINT` (SHA-256 of the master's DER client
  certificate) to pin it before the first connection. Delete `master.pin` to re-pair.
- **Server certificate:** created on first start for the names/IPs in `AGENT_SAN`. Give its
  `agent-cert.pem` to rdockr as the environment's CA certificate.

```yaml
services:
  rdockr-agent:
    image: ghcr.io/arumes31/rdockr:latest
    command: ["rdockr", "agent"]
    network_mode: host
    user: "0"
    environment:
      AGENT_LISTEN: "[::]:9001"
      AGENT_SAN: "100.64.0.10"          # the address rdockr dials
      AGENT_MASTER_FINGERPRINT: ""     # optional pre-pin
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
      - rdockr-agent:/data
    healthcheck:
      disable: true
    restart: unless-stopped
volumes:
  rdockr-agent:
```

Then in rdockr: **Environments → Add → Docker API**, URL `tcp://100.64.0.10:9001`, TLS on, CA =
the agent's `agent-cert.pem`, client certificate and key = the master's.
