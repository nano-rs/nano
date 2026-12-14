# nano PostgreSQL HA member (NAN-5214): Patroni on the exact PostgreSQL image
# the standalone service runs. The FROM digest MUST equal the `postgres`
# service pin in docker-compose.opensource.yml (a static test enforces it):
# physical replicas must share glibc/ICU with the primary, and a converted
# single-postgres install adopts its data directory in place.
#
# Enterprise role-split only (deploy/ is not part of the open-core tree).
# Build context: this directory (deploy/ is excluded by the root .dockerignore).
FROM postgres:17@sha256:846a7ddaa67a4b354ae1d21087b683901aa6113a4ed626d3787cfbf6c85e3e07

LABEL org.opencontainers.image.description="nano PostgreSQL HA member: PostgreSQL 17 + Patroni (MIT) with etcd v3"

# Patroni from the PGDG repository the base image already trusts. Its etcd3
# client needs only urllib3; python3-etcd satisfies the package's DCS
# dependency without pulling Consul/ZooKeeper/Kubernetes clients.
ARG PATRONI_VERSION=4.1.5-2.pgdg13+1
RUN apt-get update \
    && apt-get install -y --no-install-recommends "patroni=${PATRONI_VERSION}" python3-etcd \
    && rm -rf /var/lib/apt/lists/*

COPY nano-patroni-entrypoint nano-patroni-callback nano-patroni-post-bootstrap nano-etcd-leader-steer /usr/local/bin/
RUN chmod 0755 /usr/local/bin/nano-patroni-entrypoint /usr/local/bin/nano-patroni-callback \
        /usr/local/bin/nano-patroni-post-bootstrap /usr/local/bin/nano-etcd-leader-steer

# The entrypoint runs as root (TLS staging, data directory ownership) and
# execs Patroni as `postgres` through gosu.
ENTRYPOINT ["/usr/local/bin/nano-patroni-entrypoint"]
EXPOSE 5432 8008
