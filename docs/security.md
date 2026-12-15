# Security and permissions

## Docker socket

Access to the Docker socket equals root on the host. Anyone who can log in to rdockr as an administrator
can control the host. Put rdockr behind TLS (a reverse proxy) and do not expose port 9000 to the internet.

## Non-root image

The container runs as UID 10001. It gets socket access through the socket's group (`group_add` in
Compose, `--group-add` with `docker run`). If your platform cannot do that, run it as root with
`user: "0:0"` and accept that the process is root inside the container.

## Accounts and access

- First administrator: created with the one-time setup token from the container log.
- Users and teams with roles; access to environments and resources per user or team.
- LDAP and OAuth login.
- Activity log of every change.

## Secrets

The API never returns password hashes, registry passwords or TLS keys.

## Reporting

See [SECURITY.md](../SECURITY.md).
