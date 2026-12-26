# Selfsync with Docker Compose and Tailscale Serve

If you already use Tailscale on your devices, you can keep selfsync private
even on a server behind CGNAT. [Tailscale Serve](https://tailscale.com/docs/features/tailscale-serve)
handles HTTPS. You don't need your own domain or any public ports.

Each device needs Tailscale running to sync. You can edit notes offline.
Changes sync when you reconnect and open Obsidian. The standard setup also
relies on Tailscale's coordination service. If you can't install Tailscale on
a PC or [use another VPN](https://tailscale.com/docs/reference/faq/other-vpns)
on your phone, the [Caddy setup](../quickstart/) may be easier.

## 1. Connect your devices

Follow the [Tailscale quickstart](https://tailscale.com/docs/how-to/quickstart)
to join the Linux server and your Obsidian devices to the same private
network (tailnet). Install Tailscale directly on the host. You'll also need
Docker with the Compose plugin on the server.

## 2. Set up HTTPS

Check which ports Serve already uses. This example leaves 443 free.
If 8443 is taken, choose another unused HTTPS port throughout.

```sh
sudo tailscale serve status
sudo tailscale serve --bg --https=8443 http://127.0.0.1:8085
```

Follow the prompt to enable HTTPS certificates if needed. Copy the full
HTTPS URL that Serve prints, including the port. Leave Funnel off for
this port. Funnel would make the service public.

## 3. Start selfsync

For a fresh install, run these commands from the repository root on the server.
If you already run selfsync, a new directory will start a separate, empty
instance. It won't pick up your existing data.

```sh
cd deploy/tailscale
cp .env.example .env
```

Edit `.env` and paste your own URL after `SELFSYNC_PUBLIC_URL=`.
For example, `SELFSYNC_PUBLIC_URL=https://my-server.example-tailnet.ts.net:8443`.
Keep the loopback address in `docker-compose.yml` so only the host
can reach the published port directly.

```sh
mkdir -p data backups
sudo chown 65532:65532 data backups
docker compose config -q
docker compose up -d
docker compose ps
```

## 4. Connect Obsidian

Once the container is healthy, generate a one-time link for the first device.

```sh
docker compose run --rm selfsync link --vault notes --name laptop
```

Enable Selfsync in the Obsidian vault you want to sync. Open the link on
that device or choose **Connect by code** in the plugin settings and enter
the HTTPS URL and one-time code. To pair a phone, choose **Connect a new
device** on PC and scan the QR code with the phone.

## Troubleshooting

If the link fails, check that the client can reach the server on the
chosen port under your tailnet access rules. Compare the URL in `.env`
with the one shown by Serve.

```sh
sudo tailscale serve status
docker compose logs --tail=50 selfsync
```

To remove only this HTTPS listener, run
`sudo tailscale serve --https=8443 off`. This leaves the container running.
