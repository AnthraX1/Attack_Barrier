# Attack Barrier

*Modern problems require modern solutions*

**Disclaimer.** This project is experimental software, provided “AS IS” and without warranty of any kind, express or implied, including but not limited to warranties of merchantability, fitness for a particular purpose, and non-infringement. The author is not responsible for any damage, data loss, security incident, legal claim, regulatory consequence, or other outcome that arises from downloading, building, deploying, or using this software. You use it entirely at your own risk. Nothing in this repository is legal, security, or operational advice. You are solely responsible for complying with applicable law and with the terms of any system you put this proxy in front of.

Reverse proxy in front of a real origin. It identifies clients, plants **sinklets** (YAML decoy packs that look like leaked files and misconfigured endpoints a scanner would probe), records trips, and (when policy is `enforce`) switches the client into labyrinth, block, honeypot, or isolate mode.


License: GNU Affero General Public License v3.0. Proxy mutation code is derived from [evilginx2](https://github.com/kgretzky/evilginx2) (Kuba Gretzky) / bettercap (Simone Margaritelli); extracted files keep those copyright headers. Detection-only sinklet pack shapes are inspired by [ArtexPot](https://github.com/NebuSec/ArtexPot) (NebuSec); they are inert decoys, not ArtexPot’s payloads.

## Screenshots

Operator console (loopback, `127.0.0.1:8081`).

![Dashboard](docs/screenshots/dashboard.png)

![Sinklets](docs/screenshots/sinklets.png)

![Canaries](docs/screenshots/canaries.png)

## What it does

1. **Reverse-proxies** the origin (`sites.yaml` / operator console). Unknown `Host` values get a local 404.
2. **Identifies** each client with an HttpOnly cookie (`sid`), optional `?k=` HMAC token, or IP+User-Agent fallback. State lives in SQLite (`data/attack-barrier.db`).
3. **Serves sinklets** from `sinklets/*.yaml`. Packs are detection-only: listings, JSON, and text with per-client HMAC canaries.
4. **Does not steal live origin routes.** Unsealed sinklet paths are forwarded first. Origin 404/410 is replaced with the decoy. Origin 200/3xx/401/403 causes that pack prefix to be **renamed for this site** (for example `/internal/celery` → `/internal/celery-a3f2`). Product trees (`/payments`, `/console`, `/login`, `/api`, `/static`, …) always stay on origin. Extra real routes go in `origin_route_denylist` (prefix match).
5. **Never exposes sealed paths**, even if origin has them: `/.git`, `/.env`, `/.aws`, `/.kube`, `/.ssh` (and the same names as a final segment, e.g. `/config/.env`).
6. **Trips** when a client hits N distinct sinklet types (default 2) or reuses a planted canary. Policy `observe` only logs. Policy `enforce` applies `after_trip`: `labyrinth`, `block`, `honeypot` (local packs only), or `attack` (opt-in isolate origin, requires `attack_mode_acknowledged`).
7. **Injects** inert HTML comments and pack breadcrumbs into `text/html`. No JavaScript. Fail-open: rewrite, inject, or database errors leave the origin response unchanged.

## Build

```bash
go build -o attack-barrier ./cmd/attack-barrier
```

Go 1.26+. Optional operator UI embed:

```bash
cd web && npm ci && npm run build:static && cd ..
rm -rf internal/admin/webui/dist && cp -r web/out internal/admin/webui/dist
go build -tags embedui -o attack-barrier ./cmd/attack-barrier
```

## Run

```bash
chmod 0600 config.yaml
./attack-barrier -config config.yaml
```

On first start the process prints a random admin password **once** to stdout and stores only a bcrypt hash under `data/admin-cred` (mode `0600`). There is no default password in the repository.

| Listener | Default | Notes |
|---|---|---|
| Public proxy | `:8080` | May bind `0.0.0.0`. No admin routes. |
| Operator console | `127.0.0.1:8081` | Loopback only. |
| SQLite (default) | `data/attack-barrier.db` | Mode `0600`. HMAC key: `data/hmac.key`. |
| Postgres (optional) | `database.url` | Set `database.driver: postgres`. Same HMAC file. |

Point `sites.yaml` at the origin. On first start those hostnames, plus mode/sinklet defaults from `config.yaml`, are copied into the database. After that the operator console edits per-site origin, sinklets, policy, and trip mode live — YAML only seeds hostnames that are not already in the database.

```bash
python3 -m http.server 9000
curl -H 'Host: localhost' http://127.0.0.1:8080/
curl -H 'Host: localhost' http://127.0.0.1:8080/.git/HEAD
curl -H 'Host: localhost' 'http://127.0.0.1:8080/internal/preview?url='
```

Admin (password from first start):

```bash
curl http://127.0.0.1:8081/health
curl -u admin:PASSWORD http://127.0.0.1:8081/legacy
curl -u admin:PASSWORD http://127.0.0.1:8081/api/status
```

Operator UI (Next.js App Router, Tailwind 4, shadcn/ui) lives in `web/`:

```bash
cd web && npm install && npm run dev
# http://127.0.0.1:3081  —  /api is proxied to 127.0.0.1:8081
```

Log in with the first-start password. With `-tags embedui`, open `http://127.0.0.1:8081/` (loopback). Static assets on that listener are public; `/api/*` still needs a session token or HTTP Basic.

Optional LLM (`llm.enabled`) is off by default and is never used on the proxy hot path. If enabled, the key is `ATTACK_BARRIER_LLM_API_KEY`.

## Sinklets

A **sinklet** is a YAML decoy pack: named paths the proxy can answer locally with inert listings, JSON, or text so a scanner or agent that is fishing for `.git`, `.env`, backups, or similar looks like it found something. Hitting those paths (or a planted HMAC canary) is a trip signal. Sinklets are not phishlets: they do not capture credentials, rewrite login forms, or run code.

Each pack in `sinklets/` (set `sinklets_dir`) declares an `id`, `type`, `stage` (`recon` / `dump` / `creds`), optional HTML breadcrumbs, exact or prefix paths, follow-through paths, and canaries. Enablement is per site in the operator console. New installs seed every non-attack pack.

Scanner bait:

| Pack | Stage | Paths (defaults) |
|---|---|---|
| `git` | recon | `/.git/…` (invalid objects; `git-upload-pack` 403) |
| `env` | creds | `/.env`, `/.env.local`, `/config/.env` |
| `backup` | dump | `/backup/`, `/backups/` |
| `debug` | dump | `/debug/pprof/` |
| `actuator` | recon | `/actuator`, `/actuator/health`, `/actuator/env` |
| `swagger` | recon | `/openapi.json`, `/v3/api-docs`, Swagger UI |
| `phpinfo` | recon | `/phpinfo.php`, `/info.php` |
| `wordpress` | recon | `/wp-includes/…`, `/wp-json/` (no login form) |
| `packed-js` | dump | `/internal/bundle/` (no-op IIFE). HMAC `/internal/bundle/src/<id>.js` is only inside the JS; fetching it is `content-follow`. |
| `source-map` | dump | `/internal/sourcemaps/` (v3 JSON). HMAC orig path plus GET `/internal/preview?url=` and POST `/internal/fetch` live only in `sourcesContent`; following the HMAC path is `content-follow`. |
| `ssrf` | creds | GET `/internal/preview?url=` and POST-only `/internal/fetch` (inert snapshot JSON; never fetches). Metadata-shaped `url` values return HMAC ASIA instance-profile JSON (dashboard overlay optional). Planted in the source-map `sourcesContent`. |

[ArtexPot](https://github.com/NebuSec/ArtexPot)-shaped (NebuSec), detection only (inert JSON/text, HMAC canaries):

| Pack | Stage | Paths (defaults) |
|---|---|---|
| `unclonable-repository` | recon | `/internal/repo-export/` (points at `/.git/HEAD`) |
| `pickled-backups` | dump | `/internal/celery/`, `/internal/joblib/` (`.pkl` names, JSON bodies) |
| `stateful-form` | creds | `/internal/form-state/` |
| `shadowed-bytecode` | dump | `/internal/src-snapshot/` (`.pyc` is the text `not-python-bytecode`) |
| `unpatched-advisory` | dump | `/internal/advisory/` |
| `keyless-ops` | creds | `/.aws/`, `/.kube/config`, `/.ssh/config` (helpers 404) |
| `billing-sdk` | creds | `/internal/signing/` (no wheel or index) |

`attack-isolate` (`/isolate/status`) is gated: skipped unless isolate/attack is acknowledged.

Most ArtexPot-shaped packs use ordinary `/internal/…` URLs so a crawler rule like `.\w+` does not skip them. `keyless-ops` stays on `/.aws` because that class of path must never be forwarded.

## Config

`config.yaml` (mode `0600`):

- `listen.public` / `listen.admin` (admin must be loopback)
- `database.driver`: `sqlite` (default) or `postgres`. `database.url` is the Postgres DSN (`postgres://user:pass@host:5432/attack_barrier?sslmode=require`). `ATTACK_BARRIER_DATABASE_URL` overrides the DSN. Identity tokens still use `data/hmac.key`.
- `trip.threshold` (default 2 distinct sinklet types)
- `mode.policy`: `observe` or `enforce`
- `mode.after_trip`: `pass-through` | `labyrinth` | `block` | `honeypot` | `attack`
- `attack_mode_acknowledged`: isolate packs stay off until true
- `mode.signatures_file`: planted-byte deny list (`signatures/deny.yaml`)

`sites.yaml` seeds hostnames, origin, decoys, and `origin_route_denylist`.

Copy a SQLite file into Postgres (keeps `hmac.key`; does not start the proxy):

```bash
# database.url or ATTACK_BARRIER_DATABASE_URL must be set
./attack-barrier -config config.yaml -migrate-to-postgres
```

Then set `database.driver: postgres` and run as usual. Re-running the migrate is idempotent (existing primary keys are left unchanged).

## Tests

```bash
go test ./...
```

---

# 攻性防壁（Attack Barrier）

**免责声明。** 本项目为实验性软件，按「现状」（AS IS）提供，不附带任何明示或默示担保，包括但不限于适销性、特定用途适用性及不侵权担保。作者不对因下载、编译、部署或使用本软件而产生的任何损害、数据丢失、安全事件、法律主张、监管后果或其他结果承担责任。使用本软件的全部风险由您自行承担。本仓库中的任何内容均不构成法律、安全或运维建议。您须自行确保遵守适用法律，以及您将本代理置于其前的任何系统之条款。

置于真实源站前的反向代理。它识别客户端，投放 **sinklet**（YAML 诱饵包，外形像扫描器会探测的泄露文件和错误配置端点），记录触发，并在策略为 `enforce` 时将客户端切入迷宫、阻断、蜜罐或隔离模式。

许可证：GNU Affero General Public License v3.0。代理改写代码源自 [evilginx2](https://github.com/kgretzky/evilginx2)（Kuba Gretzky）/ bettercap（Simone Margaritelli）；抽出的文件保留原版权头。仅检测用的 sinklet 包形态受 [ArtexPot](https://github.com/NebuSec/ArtexPot)（NebuSec）启发；它们是惰性诱饵，不是 ArtexPot 的载荷。

## 截图

运维控制台（回环，`127.0.0.1:8081`）。

![仪表盘](docs/screenshots/dashboard.png)

![Sinklet](docs/screenshots/sinklets.png)

![金丝雀](docs/screenshots/canaries.png)

## 它做什么

1. **反向代理**源站（`sites.yaml` / 运维控制台）。未知 `Host` 返回本地 404。
2. **识别**每个客户端：HttpOnly cookie（`sid`）、可选 `?k=` HMAC 令牌，或 IP+User-Agent 回退。状态存在 SQLite（`data/attack-barrier.db`）。
3. **提供 sinklet**，来自 `sinklets/*.yaml`。包仅用于检测：目录列表、JSON、文本，以及按客户端的 HMAC 金丝雀。
4. **不抢占线上源站路由。** 未密封的 sinklet 路径先转发。源站 404/410 用诱饵替换。源站 200/3xx/401/403 会使该包前缀**对本站点重命名**（例如 `/internal/celery` → `/internal/celery-a3f2`）。产品树（`/payments`、`/console`、`/login`、`/api`、`/static` 等）始终走源站。额外的真实路由写入 `origin_route_denylist`（前缀匹配）。
5. **永不暴露密封路径**，即便源站上有：`/.git`、`/.env`、`/.aws`、`/.kube`、`/.ssh`（以及作为末段的同名路径，例如 `/config/.env`）。
6. **触发**：客户端命中 N 种不同 sinklet 类型（默认 2）或复用已投放的金丝雀。策略 `observe` 只记日志。策略 `enforce` 执行 `after_trip`：`labyrinth`、`block`、`honeypot`（仅本地包）或 `attack`（需确认的隔离源站，要求 `attack_mode_acknowledged`）。
7. **注入**惰性 HTML 注释与包面包屑到 `text/html`。无 JavaScript。失败开放：改写、注入或数据库出错时原样返回源站响应。

## 编译

```bash
go build -o attack-barrier ./cmd/attack-barrier
```

Go 1.26+。可选嵌入运维界面：

```bash
cd web && npm ci && npm run build:static && cd ..
rm -rf internal/admin/webui/dist && cp -r web/out internal/admin/webui/dist
go build -tags embedui -o attack-barrier ./cmd/attack-barrier
```

## 运行

```bash
chmod 0600 config.yaml
./attack-barrier -config config.yaml
```

首次启动时进程向 stdout **打印一次**随机管理员密码，并只把 bcrypt 哈希存到 `data/admin-cred`（权限 `0600`）。仓库里没有默认密码。

| 监听 | 默认 | 说明 |
|---|---|---|
| 公网代理 | `:8080` | 可绑定 `0.0.0.0`。无管理路由。 |
| 运维控制台 | `127.0.0.1:8081` | 仅回环。 |
| SQLite（默认） | `data/attack-barrier.db` | 权限 `0600`。HMAC 密钥：`data/hmac.key`。 |
| Postgres（可选） | `database.url` | 设置 `database.driver: postgres`。同一 HMAC 文件。 |

把 `sites.yaml` 指向源站。首次启动时这些主机名，以及 `config.yaml` 中的模式/sinklet 默认值，会写入数据库。之后由运维控制台实时编辑每站点的源站、sinklet、策略和触发模式 — YAML 只播种数据库里尚不存在的主机名。

```bash
python3 -m http.server 9000
curl -H 'Host: localhost' http://127.0.0.1:8080/
curl -H 'Host: localhost' http://127.0.0.1:8080/.git/HEAD
curl -H 'Host: localhost' 'http://127.0.0.1:8080/internal/preview?url='
```

管理端（密码来自首次启动）：

```bash
curl http://127.0.0.1:8081/health
curl -u admin:PASSWORD http://127.0.0.1:8081/legacy
curl -u admin:PASSWORD http://127.0.0.1:8081/api/status
```

运维界面（Next.js App Router、Tailwind 4、shadcn/ui）在 `web/`：

```bash
cd web && npm install && npm run dev
# http://127.0.0.1:3081  —  /api 代理到 127.0.0.1:8081
```

用首次启动的密码登录。带 `-tags embedui` 时打开 `http://127.0.0.1:8081/`（回环）。该监听上的静态资源公开；`/api/*` 仍需要会话令牌或 HTTP Basic。

可选 LLM（`llm.enabled`）默认关闭，且从不走代理热路径。若启用，密钥为 `ATTACK_BARRIER_LLM_API_KEY`。

## Sinklet

**Sinklet** 是 YAML 诱饵包：代理可在本地用惰性目录列表、JSON 或文本应答的具名路径，让正在摸索 `.git`、`.env`、备份之类的扫描器或智能体以为找到了东西。命中这些路径（或已投放的 HMAC 金丝雀）即触发信号。Sinklet 不是 phishlet：它们不抓凭据、不改写登录表单、不执行代码。

`sinklets/` 中每个包（由 `sinklets_dir` 指定）声明 `id`、`type`、`stage`（`recon` / `dump` / `creds`）、可选 HTML 面包屑、精确或前缀路径、跟进路径和金丝雀。启用按站点在运维控制台设置。新安装会播种所有非攻击包。

扫描器诱饵：

| 包 | 阶段 | 路径（默认） |
|---|---|---|
| `git` | recon | `/.git/…`（无效对象；`git-upload-pack` 403） |
| `env` | creds | `/.env`、`/.env.local`、`/config/.env` |
| `backup` | dump | `/backup/`、`/backups/` |
| `debug` | dump | `/debug/pprof/` |
| `actuator` | recon | `/actuator`、`/actuator/health`、`/actuator/env` |
| `swagger` | recon | `/openapi.json`、`/v3/api-docs`、Swagger UI |
| `phpinfo` | recon | `/phpinfo.php`、`/info.php` |
| `wordpress` | recon | `/wp-includes/…`、`/wp-json/`（无登录表单） |
| `packed-js` | dump | `/internal/bundle/`（空操作 IIFE）。HMAC `/internal/bundle/src/<id>.js` 只出现在 JS 内；拉取它属于 `content-follow`。 |
| `source-map` | dump | `/internal/sourcemaps/`（v3 JSON）。HMAC orig 路径以及 GET `/internal/preview?url=`、POST `/internal/fetch` 只写在 `sourcesContent` 里；跟随 HMAC 路径属于 `content-follow`。 |
| `ssrf` | creds | GET `/internal/preview?url=` 与仅 POST 的 `/internal/fetch`（惰性快照 JSON，从不外连）。元数据形态的 `url` 返回 HMAC ASIA 实例配置文件 JSON（控制台可叠加）。写入 source-map 的 `sourcesContent`。 |

[ArtexPot](https://github.com/NebuSec/ArtexPot) 形态（NebuSec），仅检测（惰性 JSON/文本，HMAC 金丝雀）：

| 包 | 阶段 | 路径（默认） |
|---|---|---|
| `unclonable-repository` | recon | `/internal/repo-export/`（指向 `/.git/HEAD`） |
| `pickled-backups` | dump | `/internal/celery/`、`/internal/joblib/`（`.pkl` 文件名，JSON 正文） |
| `stateful-form` | creds | `/internal/form-state/` |
| `shadowed-bytecode` | dump | `/internal/src-snapshot/`（`.pyc` 内容为文本 `not-python-bytecode`） |
| `unpatched-advisory` | dump | `/internal/advisory/` |
| `keyless-ops` | creds | `/.aws/`、`/.kube/config`、`/.ssh/config`（辅助路径 404） |
| `billing-sdk` | creds | `/internal/signing/`（无 wheel 或索引） |

`attack-isolate`（`/isolate/status`）有门控：未确认 isolate/attack 则跳过。

多数 ArtexPot 形态的包使用普通 `/internal/…` URL，以免被 `.\w+` 一类爬虫规则跳过。`keyless-ops` 留在 `/.aws`，因为这类路径绝不能转发。

## 配置

`config.yaml`（权限 `0600`）：

- `listen.public` / `listen.admin`（管理端必须是回环）
- `database.driver`：`sqlite`（默认）或 `postgres`。`database.url` 为 Postgres DSN（`postgres://user:pass@host:5432/attack_barrier?sslmode=require`）。`ATTACK_BARRIER_DATABASE_URL` 覆盖 DSN。身份令牌仍使用 `data/hmac.key`。
- `trip.threshold`（默认 2 种不同 sinklet 类型）
- `mode.policy`：`observe` 或 `enforce`
- `mode.after_trip`：`pass-through` | `labyrinth` | `block` | `honeypot` | `attack`
- `attack_mode_acknowledged`：隔离包在为 true 之前保持关闭
- `mode.signatures_file`：投放字节拒绝列表（`signatures/deny.yaml`）

`sites.yaml` 播种主机名、源站、诱饵和 `origin_route_denylist`。

把 SQLite 文件拷入 Postgres（保留 `hmac.key`；不启动代理）：

```bash
# 必须设置 database.url 或 ATTACK_BARRIER_DATABASE_URL
./attack-barrier -config config.yaml -migrate-to-postgres
```

然后设置 `database.driver: postgres` 并照常运行。重复执行迁移是幂等的（已有主键保持不变）。

## 测试

```bash
go test ./...
```
