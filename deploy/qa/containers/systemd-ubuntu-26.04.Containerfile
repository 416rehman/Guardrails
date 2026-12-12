# syntax=docker/dockerfile:1

ARG BASE_IMAGE=docker.io/library/ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd
FROM ${BASE_IMAGE}

ENV container=docker DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
      systemd systemd-sysv dbus dbus-user-session libpam-systemd \
      ca-certificates curl tar zstd sudo \
    && apt-get clean && rm -rf /var/lib/apt/lists/* \
    && find /etc/systemd/system /lib/systemd/system \
         -path '*.wants/*' \( -name '*getty*' -o -name '*udev*' -o -name '*systemd-firstboot*' \) -delete

RUN useradd --uid 10001 --create-home --home-dir /home/testuser --shell /bin/bash testuser \
    && mkdir -p /var/lib/systemd/linger \
    && touch /var/lib/systemd/linger/testuser \
    && mkdir -p /home/testuser/.claude /home/testuser/.config/systemd/user \
         /home/testuser/.local/share /home/testuser/.local/state /home/testuser/.local/bin \
    && chown -R 10001:10001 /home/testuser

STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
