# Hardened Hermes Agent image for multi-tenant concierge silos.
# Defaults to the latest official upstream image; override --build-arg HERMES_TAG=v2026.x.x to pin releases.
ARG HERMES_TAG=latest
FROM nousresearch/hermes-agent:${HERMES_TAG}

USER root

# Create unprivileged runtime user matching Helm securityContext (uid/gid 10001)
RUN (getent group 10001 >/dev/null || groupadd -g 10001 concierge) \
    && (id -u 10001 >/dev/null 2>&1 || useradd -u 10001 -g 10001 -M -d /opt/data -s /usr/sbin/nologin concierge) \
    && mkdir -p /opt/data/skills /opt/data/memories /opt/data/sessions /etc/hermes-defaults /etc/hermes-hooks /etc/hermes-skills \
    && chown -R 10001:10001 /opt/data

# Root-owned immutable entrypoint and pre_tool_call guardrail hook (non-root uid 10001 cannot modify them)
COPY docker/hermes-entrypoint.sh /usr/local/bin/hermes-entrypoint.sh
COPY docker/pre_tool_guard.py /etc/hermes-hooks/pre_tool_guard.py
RUN chmod 0755 /usr/local/bin/hermes-entrypoint.sh /etc/hermes-hooks/pre_tool_guard.py

USER 10001:10001
ENV HERMES_HOME=/opt/data \
    HERMES_DASHBOARD=true \
    HOME=/opt/data

EXPOSE 9119
ENTRYPOINT ["/usr/local/bin/hermes-entrypoint.sh"]
