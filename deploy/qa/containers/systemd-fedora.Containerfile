# syntax=docker/dockerfile:1

ARG BASE_IMAGE=docker.io/library/fedora:latest@sha256:a7d72ba2745b100a3351087472e5ee7b2450af7cf331e7673007e3817612839c
FROM ${BASE_IMAGE}

ENV container=docker

RUN dnf -y install --setopt=install_weak_deps=False \
      systemd systemd-pam dbus-broker ca-certificates tar zstd util-linux shadow-utils \
    && (command -v curl >/dev/null 2>&1 || dnf -y install --setopt=install_weak_deps=False --allowerasing curl) \
    && dnf clean all && rm -rf /var/cache/dnf /var/cache/libdnf5 \
    && find /etc/systemd/system /usr/lib/systemd/system \
         -path '*.wants/*' \( -name '*getty*' -o -name '*udev*' -o -name '*systemd-firstboot*' \) -delete

RUN useradd --uid 10001 --create-home --home-dir /home/testuser --shell /bin/bash testuser \
    && mkdir -p /var/lib/systemd/linger \
    && touch /var/lib/systemd/linger/testuser \
    && mkdir -p /home/testuser/.claude /home/testuser/.config/systemd/user \
         /home/testuser/.local/share /home/testuser/.local/state /home/testuser/.local/bin \
    && chown -R 10001:10001 /home/testuser

STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
