# oculus-family-relay: holds family requests and answers for devices that are away. See README.md.

FROM registry.fedoraproject.org/fedora:45 AS build
RUN dnf -y install gcc meson vala gettext libsodium-devel libxcrypt-devel libgee-devel glib2-devel \
      json-glib-devel libsoup3-devel
COPY . /src
RUN meson setup /tmp/build /src --prefix=/usr -Drelay_only=true \
      && meson test -C /tmp/build --print-errorlogs \
      && DESTDIR=/out meson install -C /tmp/build

FROM registry.fedoraproject.org/fedora-minimal:45
# Only the client is used, to ask the host's (or the sidecar's) tailscaled who is calling
RUN printf '[tailscale-stable]\nname=Tailscale stable\nbaseurl=https://pkgs.tailscale.com/stable/fedora/$basearch\nenabled=1\ntype=rpm\nrepo_gpgcheck=1\ngpgcheck=1\ngpgkey=https://pkgs.tailscale.com/stable/fedora/repo.gpg\n' > /etc/yum.repos.d/tailscale.repo \
      && microdnf -y install --setopt=install_weak_deps=False glib2 json-glib libgee libsodium libxcrypt libsoup3 tailscale \
      && microdnf clean all \
      && install -d -o 65532 -g 65532 -m 0700 /var/lib/oculus-family-relay
COPY --from=build /out/usr/bin/oculus-family-relay /usr/bin/
COPY --from=build /src/LICENSE /usr/share/licenses/oculus-family-relay/
LABEL org.opencontainers.image.title="Oculus family relay" \
      org.opencontainers.image.source="https://github.com/oculus-desktop/oculus-family" \
      org.opencontainers.image.licenses="GPL-3.0-or-later"
ENV STATE_DIRECTORY=/var/lib/oculus-family-relay
VOLUME /var/lib/oculus-family-relay
USER 65532:65532
ENTRYPOINT ["/usr/bin/oculus-family-relay"]
