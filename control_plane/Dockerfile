# Control plane image: one image, three containers (roadmap step 4c; see control_plane/AGENTS.md, "Containers").
#
#   histarium-operator  python -m src.operator_app   uid 10001  supervisor, operator API/UI on 8090 (its own
#                                                             network only), state store, launcher socket, RPC
#   histarium-proxy     python -m src.sandbox_facing uid 10002  model proxy + CONNECT forward proxy on 8080 (joins
#                                                             each sandbox network as `control-plane`), runner relay
#   histarium-gitlog    python -m src.workspace_files.gitlog_service  uid 10003  dulwich commit reader; no network
#
# Each runs as a numeric non-root uid with no capabilities, read-only, with --init; the host launcher refuses
# to attach anything but the proxy to a sandbox network. `python3 -m deploy up` (deploy/AGENTS.md) runs all
# three with their users, groups, mounts, networks and AppArmor profiles; the CMD and HEALTHCHECK below are the
# operator's and are set per service there.

# Pinned by digest (tag python3.12-alpine, resolved 2026-11-15); bump deliberately.
FROM astral/uv:python3.12-alpine@sha256:77f6e42a88636e1a4eb30d0a250aaba62226e93566df21855bc3a2709865b3be

WORKDIR /app

COPY control_plane/pyproject.toml control_plane/uv.lock ./
RUN uv sync --no-dev --frozen --no-install-project

# Optional: install test dependencies (pass --build-arg INSTALL_TESTS=true)
ARG INSTALL_TESTS=false
RUN if [ "$INSTALL_TESTS" = "true" ]; then \
    uv sync --frozen --extra test --no-install-project; \
    fi

ENV PATH="/app/.venv/bin:$PATH"
ENV PYTHONPATH="/app/control_plane:/app"
ENV PYTHONDONTWRITEBYTECODE=1

COPY control_plane control_plane
COPY shared_data shared_data

USER 10001:10001
WORKDIR /app/control_plane

EXPOSE 8080 8090

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["python", "-m", "src.healthcheck", "operator"]

CMD ["python", "-m", "src.operator_app"]
