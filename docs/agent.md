# rdockr agent

`rdockr agent` (same image) serves a host's Docker socket to one rdockr server over mutual TLS.
rdockr adds the host as a normal **Docker API** environment (`tcp://host:9001`, TLS), so stacks,
the console and snapshots work as on a local socket.

- **Network:** only clients from Tailscale (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`) and private
  networks (RFC 1918, ULA, loopback) are accepted. Override with `AGENT_ALLOW` (comma-separated CIDRs).
  Run it with `network_mode: host` so the agent sees real client addresses.
- **Master lock:** set `AGENT_MASTER_FINGERPRINT` (SHA-256 of the master's DER client certificate,
  shown below) so only that master is ever served. Without it the agent pins the first client
  certificate that connects, and until rdockr connects any device in the allowed networks could
  take that place; the agent logs a warning then. The pin lives in `/data/master.pin`. To re-pair: stop
  the agent, set `AGENT_MASTER_FINGERPRINT` to the new master's fingerprint (or clear it), delete
  `master.pin` from the agent's volume, then recreate the container.
- **IPv6:** the default `[::]:9001` falls back to `0.0.0.0:9001` where IPv6 is disabled.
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
      AGENT_MASTER_FINGERPRINT: "<sha256 of the master certificate>"  # see below
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
      - rdockr-agent:/data
    healthcheck:
      disable: true
    restart: unless-stopped
volumes:
  rdockr-agent:
```

Register it with rdockr. The web form has no certificate fields yet, so use the API:

```sh
# once: the master client certificate (keep master-key.pem secret)
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 \
  -subj /CN=rdockr-master -keyout master-key.pem -out master-cert.pem
openssl x509 -in master-cert.pem -outform DER | sha256sum   # AGENT_MASTER_FINGERPRINT

# per host: the agent certificate, then the environment
docker exec rdockr-agent cat /data/agent-cert.pem > agent-cert.pem
curl -H "Authorization: Bearer $TOKEN" -F Name=host1 -F EndpointCreationType=1 \
  -F URL=tcp://100.64.0.10:9001 -F TLS=true -F TLSCACertFile=@agent-cert.pem \
  -F TLSCertFile=@master-cert.pem -F TLSKeyFile=@master-key.pem http://rdockr:9000/api/endpoints
```
