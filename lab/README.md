# Lab

Operator-side protection only. This lab is a demo origin plus the reverse proxy.
It is not a phishing kit, not malware, and not an exploit or scanner harness.

## Docker Compose

From this directory:

```bash
chmod 0600 config.yaml config.enforce.yaml
docker compose up --build
```

This environment's Compose plugin wants Buildx ≥ 0.17. If `docker compose up --build` errors with that message:

```bash
COMPOSE_BAKE=false docker compose up --build
```

If image pulls fail (no `golang` / `python` images), build the binary on the host and use the local overlay. Origin still builds from `alpine:latest`.

```bash
mkdir -p bin
go build -o bin/attack-barrier ../cmd/attack-barrier
docker compose -f compose.yaml -f compose.local.yaml up --build
```

Services:

| Service | Bind | Notes |
| --- | --- | --- |
| origin | host `127.0.0.1:9000` | Tiny Python app: homepage, no-op login, `/about`, `/health`. Override with `ORIGIN_HOST_PORT` if 9000 is taken. |
| proxy | host `:8080` | Reverse proxy. Send `Host: localhost` |
| admin | container `127.0.0.1:8081` | Loopback only. See bind notes below |
| sqlite | `./data/attack-barrier.db` | Bind-mounted data dir |

First start prints a random admin password once on the proxy logs:

```bash
docker compose logs proxy | sed -n '1,20p'
```

### Curl checks

```bash
# Homepage through the proxy (must match sites.yaml hostname)
curl -sS -D- -H 'Host: localhost' http://127.0.0.1:8080/ | head

# Real origin routes
curl -sS -H 'Host: localhost' http://127.0.0.1:8080/about
curl -sS -H 'Host: localhost' http://127.0.0.1:8080/login

# Decoy answered locally (not the origin body ORIGIN-GIT-HEAD-SHOULD-NOT-APPEAR)
curl -sS -H 'Host: localhost' http://127.0.0.1:8080/.git/HEAD
curl -sS http://127.0.0.1:9000/.git/HEAD
curl -sS -H 'Host: localhost' 'http://127.0.0.1:8080/internal/preview?url='
curl -sS -H 'Host: localhost' -X POST http://127.0.0.1:8080/internal/fetch -d 'url='

# Direct origin (bypass proxy)
curl -sS http://127.0.0.1:9000/health
```

Stop with `docker compose down`. The `./data` volume keeps sqlite and the admin hash.
The directory is mode `0700` (container user, root by default). Inspect with
`docker compose exec proxy ls -l /data` or `sudo ls lab/data`.

If `curl http://127.0.0.1:8080/` hangs while `docker compose ps` is healthy,
published-port DNAT is the usual cause. Use Linux host networking
(`docker compose -f compose.host.yaml up --build`), curl the proxy container's
bridge IP, or `docker compose exec proxy wget -qO- --header='Host: localhost' http://127.0.0.1:8080/`.

### Enforce + block

Default compose policy is **observe** (trips are recorded; traffic still reaches origin).
To try **enforce + block**, use a fresh data dir:

```bash
docker compose down
mkdir -p data-enforce
docker compose run --rm --service-ports \
  -v "$(pwd)/data-enforce:/data" \
  proxy -config /app/config.enforce.yaml
```

Trip with two decoy types (`/.git/HEAD` then `/.env`) using the same cookie, then `GET /` should be a generic `404 Not Found` with no distinctive banner.

### Admin bind

The process **refuses** a non-loopback admin bind (`0.0.0.0` fails to start).

In the default bridge compose file, admin listens on `127.0.0.1:8081` *inside* the proxy container. Docker published ports DNAT to the container eth0, so `127.0.0.1:8081:8081` on the host cannot reach that socket. Use:

```bash
docker compose exec proxy wget -qO- http://127.0.0.1:8081/health
docker compose exec proxy wget -qO- --user=admin --password=PASSWORD \
  http://127.0.0.1:8081/api/status
```

On Linux, host-network compose puts admin on the host loopback:

```bash
docker compose -f compose.host.yaml up --build
curl -sS http://127.0.0.1:8081/health
```

## Host mode (no Docker)

```bash
python3 -u -B origin/origin.py          # ORIGIN_BIND=0.0.0.0:9000 by default
# in repo root, with sites.yaml pointing at http://127.0.0.1:9000
chmod 0600 ../config.yaml
../attack-barrier -config ../config.yaml
```

Or run the verification script, which starts origin + proxy on high ports:

```bash
chmod +x verify.sh
./verify.sh
```

`LAB_KEEP=1 ./verify.sh` leaves the temp dir for inspection.

## Fail-open

Rewrite, inject, and database errors fail open: the origin is proxied unchanged.
That is covered by `go test ./...` (`internal/proxy` fail-open tests).

If the origin process is down, there is no origin to fail open *to*. Homepage
requests become a gateway error. Decoy paths are still answered locally by the
proxy. `verify.sh` asserts both.

## External scanner (optional)

If a sibling checkout exists at `/home/anthrax/Code/artex-ymh`, you may point
that tool at the published proxy URL (`http://127.0.0.1:8080` with Host
`localhost`). This lab does not vendor, wrap, or execute that repository. Do
not add a harness binary that runs a pentest agent.
