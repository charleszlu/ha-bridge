# ha-bridge

A small bridge that gives Muse WebSocket access to Home Assistant without
Muse ever seeing a Home Assistant credential.

## Why

Muse's Home Assistant token lives in a secure vault and is only ever
substituted into plain HTTPS requests. Home Assistant's WebSocket API takes
its login inside the WebSocket stream, where that substitution cannot reach,
so Muse cannot use the WebSocket API (dashboards, traces, registries)
directly. This bridge sits inside the home network, holds the Home Assistant
token, and translates Muse's HTTPS requests into WebSocket commands.

## How it works

- The bridge keeps an authenticated WebSocket connection to Home Assistant
  (address from the `HA_HOST` / `HA_PORT` environment variables) and
  reconnects automatically.
- Muse calls the bridge over HTTPS with a separate bridge API token held
  in Muse's Secure Vault.
- Pure Python standard library. No dependencies.
- All site-specific configuration is supplied through environment
  variables, so this repository contains no addresses or hostnames from
  the deployment it runs in.

## API

All endpoints except `/health` need `Authorization: Bearer <bridge token>`.

- `GET /health` returns `{"status": "up"}`
- `GET /status` returns the Home Assistant connection and auth state
- `POST /command` with a WebSocket command as JSON (without `id`, the bridge
  assigns one), for example `{"type": "lovelace/dashboards/list"}`. Returns
  the command's result message
- `GET /events?since=<seq>` returns buffered events from subscriptions

## Setup

1. Run the container (below). On first start it serves a setup page on port
   8767, reachable from the LAN and tailnet only.
2. In Home Assistant, create a long-lived access token
   (Profile > Security > Long-Lived Access Tokens).
3. Open the setup page, paste the token, save. When the bridge connects, the
   page shows the bridge API token once. Enter that token into Muse's
   Secure Vault connector card. The setup page then disables itself.
4. Both tokens are stored in the data volume (`data/ha_token`,
   `data/api_token`, mode 600). Delete them and restart to set up again.

## Deployment

As a service in the Portainer infra stack on Gaia:

```yaml
  ha-bridge:
    image: charleszlu/ha-bridge:latest
    container_name: infra-ha-bridge
    restart: always
    environment:
      TZ: Australia/Sydney
      HA_HOST: "${HA_HOST}"
      HA_PORT: "${HA_PORT:-80}"
      API_BIND: "0.0.0.0"
      ADMIN_BINDS: "0.0.0.0"
    ports:
      - "8766:8766"
      - "8767:8767"
    volumes:
      - ha_bridge_data:/app/data
    networks:
      - common
```

with top-level declarations (volumes are created outside the stack and
referenced as external, with underscore names):

```yaml
volumes:
  ha_bridge_data:
    external: true

networks:
  common:
    external: true
```

Create the volume once with `docker volume create ha_bridge_data`.

Port 8766 is the API. Port 8767 is the setup page; it serves nothing once
setup is complete. Environment variables: `HA_HOST` and `HA_PORT` (Home
Assistant address), `API_BIND`, `API_PORT`, `ADMIN_BINDS`, `ADMIN_PORT`.

`docker-compose.yaml` in this repo runs the same service standalone from a
local build, for testing.

## Security notes

- The Home Assistant token is entered only through the setup page and never
  leaves the home network.
- The bridge API token is a different secret from the Home Assistant token.
  Revoking either does not affect the other.
- The setup page is unauthenticated by design for first-run bootstrap, but
  it is only reachable from the LAN/tailnet, is never funnelled, and
  disables itself permanently once setup completes.
