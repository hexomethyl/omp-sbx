FROM docker.io/nginxinc/nginx-unprivileged:stable
USER root
RUN apt-get update \
 && apt-get -y upgrade \
 && apt-get install -y --no-install-recommends ca-certificates iproute2 \
 && rm -rf /var/lib/apt/lists/*
USER 101
