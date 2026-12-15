# Security policy

## Supported versions

Only the latest release gets security fixes.

## Report a vulnerability

Do not open a public issue. Report it privately through
[GitHub Security Advisories](https://github.com/arumes31/rdockr/security/advisories/new).

Include the version, how to reproduce, and the impact you expect. You get an answer within 7 days.
We publish an advisory and credit you (if you want) once a fix is released.

## Scope notes

rdockr controls the Docker engine it is connected to, which equals root on that host. Reports about
"an administrator can run privileged containers" are expected behaviour. Reports about crossing access
boundaries (a user or team reaching resources it was not granted, secrets returned by the API, login
bypass, tunnel abuse) are in scope.
