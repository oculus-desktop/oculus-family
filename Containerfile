# oculus-family-relay: holds family requests and answers for devices that are away. See README.md.

FROM registry.fedoraproject.org/fedora:45 AS build
RUN dnf -y install gcc meson vala gettext libsodium-devel libxcrypt-devel libgee-devel glib2-devel \
      json-glib-devel libsoup3-devel
# oculus-link (shared with oculus-pairing). Built here: the Oculus RPM repo has no arm64 packages.
ADD https://github.com/oculus-desktop/oculus-link/archive/refs/tags/27.0-1.tar.gz /tmp/oculus-link.tar.gz
RUN mkdir /tmp/link && tar -xzf /tmp/oculus-link.tar.gz -C /tmp/link --strip-components=1 \
      && meson setup /tmp/link-build /tmp/link --prefix=/usr --libdir=lib64 \
      && meson install -C /tmp/link-build \
      && DESTDIR=/out meson install -C /tmp/link-build --no-rebuild --tags runtime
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
COPY --from=build /out/usr/lib64/liboculuslink.so.1* /usr/lib64/
COPY --from=build /out/usr/bin/oculus-family-relay /usr/bin/
COPY --from=build /src/LICENSE /usr/share/licenses/oculus-family-relay/
LABEL org.opencontainers.image.title="Oculus family relay" \
      org.opencontainers.image.source="https://github.com/oculus-desktop/oculus-family" \
      org.opencontainers.image.licenses="GPL-3.0-or-later"
ENV STATE_DIRECTORY=/var/lib/oculus-family-relay
VOLUME /var/lib/oculus-family-relay
USER 65532:65532
ENTRYPOINT ["/usr/bin/oculus-family-relay"]
