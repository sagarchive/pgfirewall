# Security policy

pgfirewall handles database change data and must be operated with the same sensitivity as PostgreSQL itself.

## Production requirements

- Use TLS on remotely reachable downstream PostgreSQL listeners.
- Use SCRAM credentials for downstream clients.
- Use verified TLS to the PostgreSQL source when the network is not fully trusted.
- Protect the admin API with TLS and a bearer token.
- Store the spool and recovery mirror on encrypted storage when required by your security policy.
- Restrict filesystem access to the pgfirewall service account.
- Rotate source, downstream and mirror credentials through your normal secret-management system.

`allow_insecure=true` is intended only for isolated test environments.

## Vulnerability reports

Do not disclose suspected data-loss, authentication-bypass or remote-code-execution vulnerabilities publicly before a fix is available. Report them privately to dev.sagarparmar@gmail.com, or through GitHub's private vulnerability reporting on this repository. Include the pgfirewall version, PostgreSQL version and steps to reproduce.
