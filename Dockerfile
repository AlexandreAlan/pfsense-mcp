FROM python:3.12-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends openssh-client \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --shell /usr/sbin/nologin mcpuser

WORKDIR /app

COPY pyproject.toml README.md ./
COPY pfsense_mcp ./pfsense_mcp

RUN pip install --no-cache-dir .

USER mcpuser

ENV PFSENSE_MCP_READONLY=1
ENV PFSENSE_MCP_AUDIT_LOG=/tmp/pfsense-mcp-audit.jsonl

ENTRYPOINT ["pfsense-ssh-mcp"]
