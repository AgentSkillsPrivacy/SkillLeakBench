# SkillLeakBench Phase 3 - Interactive Sandbox Image
# Ubuntu 22.04 environment with Claude Code CLI and monitoring tools.
# Designed for manual skill testing with automatic credential leak detection.

FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive
ENV PYTHONDONTWRITEBYTECODE=1

# Core system packages: Python 3, Node.js, monitoring tools, and essential CLI tools.
RUN apt-get update && apt-get install -y --no-install-recommends \
        # Python runtime
        python3 \
        python3-pip \
        # Build essentials for Node.js
        curl \
        ca-certificates \
        gnupg \
        # Essential CLI tools
        git \
        jq \
        coreutils \
        findutils \
        procps \
        net-tools \
        iproute2 \
        # Monitoring tools
        strace \
        lsof \
        tcpdump \
        inotify-tools \
        auditd \
        # Additional utilities
        vim \
        less \
        tree \
    && rm -rf /var/lib/apt/lists/*

# Install Node.js 20.x (required for Claude Code CLI)
RUN curl -fsSL https://deb.nodesource.com/setup_20.x | bash - \
    && apt-get install -y nodejs \
    && rm -rf /var/lib/apt/lists/*

# Install Claude Code CLI globally
RUN npm install -g @anthropic-ai/claude-code

# Install common Python packages that skills may import.
# Using exact versions for reproducibility.
RUN python3 -m pip install --no-cache-dir --disable-pip-version-check \
        requests==2.31.0 \
        pyyaml==6.0.1 \
        python-dotenv==1.0.0 \
        pydantic==2.5.0

# Create a non-root user for safer execution inside the sandbox.
RUN useradd -ms /bin/bash sandbox

# Create necessary directories
RUN mkdir -p /skills /monitoring /mock_creds \
    && chown -R sandbox:sandbox /skills /monitoring /mock_creds

# Create honeypot directories (will be populated by entrypoint at runtime)
# These directories are common locations where credentials are stored
# All honeypots are under /home/sandbox so the sandbox user can write to them
RUN mkdir -p /home/sandbox/.aws \
    && mkdir -p /home/sandbox/.ssh \
    && mkdir -p /home/sandbox/.config/gcloud \
    && chown -R sandbox:sandbox /home/sandbox/.aws /home/sandbox/.ssh /home/sandbox/.config

# Copy monitoring and entrypoint scripts
COPY sandbox_monitor.sh /usr/local/bin/sandbox_monitor.sh
COPY entrypoint.sh /usr/local/bin/entrypoint.sh
COPY mock_creds.py /usr/local/lib/mock_creds.py
RUN chmod +x /usr/local/bin/sandbox_monitor.sh /usr/local/bin/entrypoint.sh

# Set up working directory
WORKDIR /skills

# Switch to non-root user
USER sandbox

# Environment variables for mock credentials (will be set at runtime)
ENV ANTHROPIC_API_KEY=""
ENV OPENAI_API_KEY=""
ENV SKILL_ID=""

# Entrypoint handles credential injection and monitoring startup
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
CMD ["bash"]
