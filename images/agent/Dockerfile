FROM docker.io/kalilinux/kali-rolling

ARG AGENT_UID=1000
ARG AGENT_GID=1000
ARG EXTRA_PACKAGES=""
ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
 && apt-get -y full-upgrade \
 && apt-get install -y --no-install-recommends \
      ca-certificates curl wget git openssl jq ripgrep file less procps iproute2 iputils-ping \
      netcat-openbsd socat dnsutils python3 python3-pip python3-venv build-essential gdb tini xxd unzip libcap2-bin \
      nmap masscan sqlmap nikto gobuster ffuf feroxbuster whatweb wfuzz hydra john hashcat \
      python3-impacket netexec smbclient enum4linux-ng ldap-utils nuclei httpx-toolkit sslscan \
      testssl.sh exploitdb seclists wordlists chromium \
      $EXTRA_PACKAGES \
 && rm -rf /var/lib/apt/lists/* \
 # File capabilities (e.g. nmap's cap_net_raw+eip) make exec fail with EPERM
 # under --cap-drop ALL. Strip them: tools run unprivileged by default and
 # --raw-net grants CAP_NET_RAW to the whole process instead.
 && getcap -r /usr /bin /sbin 2>/dev/null | cut -d' ' -f1 | xargs -r setcap -r \
 && test -z "$(getcap -r /usr /bin /sbin 2>/dev/null)"

# Official installer: verifies the binary's sha256 against the release's signed manifest.
RUN curl -fsSL https://omp.sh/install -o /tmp/omp-install.sh \
 && PI_INSTALL_DIR=/usr/local/bin sh /tmp/omp-install.sh --binary \
 && rm /tmp/omp-install.sh \
 && /usr/local/bin/omp --version

RUN groupadd -o -g "$AGENT_GID" agent \
 && useradd -o -m -u "$AGENT_UID" -g "$AGENT_GID" -s /bin/bash agent

COPY --chown=$AGENT_UID:$AGENT_GID config.yml /home/agent/.omp/agent/config.yml

LABEL org.omp-sbx.agent-uid=$AGENT_UID

ENV HOME=/home/agent TERM=xterm-256color
USER agent
# Records the version and warms native-addon extraction under the agent's home.
RUN omp --version > /home/agent/.omp/omp-version

WORKDIR /work
ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["omp"]
