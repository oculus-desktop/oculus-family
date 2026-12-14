# Family relay

Parental controls send a child's request straight to the parent's computer. When the two are never on at the same
time, something else on the tailnet has to hold the message. Every Oculus computer does that already; this container
does it for a home server, NAS or Raspberry Pi that runs something else.

It only stores sealed messages for up to 24 hours. It has no accounts, keys or settings, and can't read, change or
forge what it holds. Computers find it by themselves: nothing needs to be configured on them.

**Never publish its port (47632) outside the tailnet.**

## On a machine that is already on the tailnet

```sh
podman run -d --name family-relay --network host \
    -v /var/run/tailscale:/var/run/tailscale \
    -v family-relay:/var/lib/oculus-family-relay \
    ghcr.io/oculus-desktop/family-relay
```

`docker run` takes the same options. It listens on the machine's Tailscale addresses only. On SELinux systems add
`--security-opt label=disable` so it can use the Tailscale socket.

## With its own Tailscale device

[compose.yaml](compose.yaml) runs a Tailscale sidecar with the relay in its network:

```sh
TS_AUTHKEY=tskey-auth-... docker compose up -d
```

Sign the sidecar in to the same tailnet as the family's computers. It needs kernel networking (`/dev/net/tun`), because
the relay tells callers apart by their tailnet address.

## As a Tailscale Service (optional)

This lists the relay as `svc:oculus-family` in the admin console. Computers don't need it to find the relay. It needs
a tailnet with that service defined, and the sidecar signed in with a **tagged** auth key and approved as its host
(Headscale has no Services).

Add `OCULUS_FAMILY_FORWARD_PORT: "47633"` to the relay's `environment`, then:

```sh
docker compose exec tailscale tailscale serve --service=svc:oculus-family \
    --tcp=47632 --proxy-protocol=1 tcp://127.0.0.1:47633
```

The relay believes whatever address a connection to that loopback port announces, so leave the variable unset
unless you use this.
