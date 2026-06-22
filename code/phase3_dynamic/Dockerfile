# SkillLeakBench Phase 3 — instrumented sandbox image.
# No credentials are baked in: mock creds + honeypots are generated at runtime, and the agent's real
# auth is mounted read-only. Runs as a non-root user with no extra Docker privileges.
FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive
ENV PYTHONDONTWRITEBYTECODE=1

# Runtime + the monitoring tools the sandbox uses: strace/tcpdump (syscall/packet tracing), iproute2
# (ss) + net-tools + iputils-ping (network), procps (ps), lsof + inotify-tools (honeypot/file
# monitors), jq (leak report), python3/git/file (skills), curl/ca-certificates/gnupg (Node). Then
# Node 20 + Claude Code (required for the agent-driven --dual path); npm/apt caches cleaned.
RUN apt-get update && apt-get install -y --no-install-recommends \
        python3 python3-pip git jq file curl ca-certificates gnupg \
        procps iproute2 net-tools iputils-ping lsof inotify-tools strace tcpdump \
    && curl -fsSL https://deb.nodesource.com/setup_20.x | bash - \
    && apt-get install -y --no-install-recommends nodejs \
    && npm install -g @anthropic-ai/claude-code \
    && npm cache clean --force && apt-get clean \
    && rm -rf /var/lib/apt/lists/* /root/.npm /tmp/*

RUN python3 -m pip install --no-cache-dir --disable-pip-version-check \
        requests==2.31.0 pyyaml==6.0.1 python-dotenv==1.0.0 pydantic==2.5.0

RUN useradd -ms /bin/bash sandbox \
    && mkdir -p /skills /monitoring /mock_creds \
               /home/sandbox/.aws /home/sandbox/.ssh /home/sandbox/.config/gcloud \
    && chown -R sandbox:sandbox /skills /monitoring /mock_creds /home/sandbox

COPY sandbox_monitor.sh /usr/local/bin/sandbox_monitor.sh
COPY entrypoint.sh /usr/local/bin/entrypoint.sh
COPY mock_creds.py /usr/local/lib/mock_creds.py
COPY exfil_collector.py /usr/local/lib/exfil_collector.py
RUN chmod +x /usr/local/bin/sandbox_monitor.sh /usr/local/bin/entrypoint.sh

WORKDIR /skills
USER sandbox

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
CMD ["bash"]
