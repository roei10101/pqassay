`pqassay.py init` writes a first `pqassay.yml` from the repository's
Dockerfiles: the server's Dockerfile and build context, its TLS or SSH
port from `EXPOSE`, and `starttls:` for PostgreSQL, MySQL and LDAP
servers, each guess marked with a comment. It builds and runs nothing,
validates the file like a run would, and does not overwrite an existing
file without `--force`.
