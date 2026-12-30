<p align="center">
  <img src="assets/icon-256.png" width="120" alt="gitea" />
</p>

# gitea

First-party [orca](https://github.com/argyle-labs/orca) plugin for
[Gitea](https://gitea.io), the self-hostable Git service. It registers no
operations: it implements orca's typed seams, so Gitea answers the same generic
release, change-request, runner, diagnostics and notification calls any other
forge would.

Gitea runs perfectly well on its own — you can stand it up by hand with Docker
Compose or in an LXC container, and orca will happily manage an instance you
deployed yourself. Both paths are documented below.

---

## Run it without orca (standalone)

Gitea is a single Go binary plus a data directory. The plugin's deploy verb is
meant to run it two ways (not implemented yet) — a `gitea/gitea` + `postgres`
compose stack (docker substrate) or a Gitea + Postgres pair inside an LXC
container (lxc substrate). You can reproduce either by hand.

### Docker Compose

The docker substrate is meant to run the `gitea/gitea` image against a
`postgres` backend. A minimal hand-run equivalent:

```yaml
services:
  gitea:
    image: gitea/gitea:latest
    environment:
      - USER_UID=1000
      - USER_GID=1000
      - GITEA__database__DB_TYPE=postgres
      - GITEA__database__HOST=db:5432
      - GITEA__database__NAME=gitea
      - GITEA__database__USER=gitea
      - GITEA__database__PASSWD=gitea
      - GITEA__server__ROOT_URL=https://gitea.example/
    restart: unless-stopped
    volumes:
      - ./gitea/data:/data                 # repos, LFS, config, DB dumps
      - /etc/timezone:/etc/timezone:ro
      - /etc/localtime:/etc/localtime:ro
    ports:
      - "3000:3000"                        # web UI + REST API
      - "2222:22"                          # git-over-SSH (host 2222 -> container 22)
    depends_on:
      - db

  db:
    image: postgres:16
    environment:
      - POSTGRES_USER=gitea
      - POSTGRES_PASSWORD=gitea
      - POSTGRES_DB=gitea
    restart: unless-stopped
    volumes:
      - ./postgres:/var/lib/postgresql/data
```

```sh
docker compose up -d
docker compose ps
```

Gitea serves the web UI and REST API on port **3000** and git-over-SSH on
container port **22** (mapped to host **2222** above so it never collides with
the host's own sshd). All persistent state — repositories, LFS objects, the app
config, and `gitea dump` archives — lives under **`/data`** in the container.

### LXC

The lxc substrate is meant to provision a Proxmox LXC (with `nesting=1`,
`keyctl=1`) and install Gitea + Postgres inside it. A minimal hand-run
equivalent:

```sh
# on the Proxmox host — create an unprivileged container with nesting enabled
pct create 200 local:vztmpl/debian-12-standard_amd64.tar.zst \
  --hostname gitea --features nesting=1,keyctl=1 \
  --net0 name=eth0,bridge=vmbr0,ip=dhcp --unprivileged 1
pct start 200

# inside the container — install Postgres + the Gitea binary, then run it as a service
pct exec 200 -- apt-get install -y postgresql
# create the gitea DB/role, drop the Gitea binary at /usr/local/bin/gitea,
# point app.ini at postgres, and run it under systemd.
```

See the [Gitea docs](https://docs.gitea.com/installation/install-from-binary)
for the full binary-install walkthrough. Whichever way you run it, `gitea dump`
produces the portable archive orca's backup verbs are meant to use (not
implemented yet — see below).

---

## With orca

### Endpoints

`#[endpoint_resource]` defines the endpoint row (routes, a `#[secret]` API
token, `host_system`, disk watermarks, artifact retention) with every CRUD
operation skipped: endpoints come from configuration and orca reconciles them.
Each seam call resolves the endpoint's first reachable route and its token.

### Seams

| Seam | What Gitea answers |
| --- | --- |
| `release_host` | `release` reads a release by repo URL and tag (prerelease, draft, asset count); `set_prerelease` moves it between beta and stable. |
| `change_host` | `open` opens a pull request from a pushed branch; `status` reports it open, merged or closed. |
| `runner_host` | `runner_status` reports an Actions runner idle, active or offline, refusing an endpoint that does not serve the runner's registered address. |
| `diagnostics` | `storage-pressure:<endpoint>` and `artifact-retention:<endpoint>` findings with a `storage-remediate::<endpoint>` repair, plus open PRs with failing CI. Disk usage comes from orca's `system.health` for the endpoint's `host_system`. |
| `notification_source` | Release failures and stale drafts. |

`release_host` and `change_host` pick the enabled endpoint whose route shares
the repo URL's origin.

### Not yet behind a seam

Runner install/upgrade/heal/drain/adopt, bot and token provisioning, commit
signing, merge style, release publishing, CI failure logs, artifact pruning and
admin cron tasks remain private Rust in this crate until orca grows the seam
each needs. Deploy and `gitea dump` backup/restore are not implemented;
`dump.rs` holds the dump argv and archive checks a backup kind will use.

---

## Layout

- `src/` — the plugin (pure Rust):
  - `forge.rs` — the `release_host` and `change_host` seams.
  - `runner/status.rs` — the `runner_host` seam; the rest of `runner/` is the
    act_runner layout, renderers, plans and executor.
  - `storage.rs` — storage pressure, watermark cleanup and the `diagnostics`
    provider; `ci_failure.rs` adds its failing-CI findings.
  - `release_watch.rs` — the `notification_source` backend.
  - `tools.rs` — the endpoint row and client/token resolution.
  - `ci.rs`, `log_excerpt.rs`, `artifacts.rs`, `bot.rs`, `signing.rs`,
    `releases.rs`, `release_pending.rs`, `dump.rs` — private Gitea logic.
  - `lib.rs`, `main.rs` — plugin wiring and the `Plugin` builder entrypoint.
- `specs/` — the vendored Gitea API spec (`gitea.swagger2.json` and the
  converted `gitea.openapi.json` the typed client is generated from).
- `spec-tools/prep_spec.py` — spec-normalization transforms applied on refresh.
- `build.rs` — generates the typed Gitea client at build time.
- `assets/` — plugin icon.

---

## ABI

Subprocess/UDS plugin (the `Plugin` builder in `src/main.rs`) — orca's loader
spawns the `[[bin]]` and speaks the wire protocol over a Unix socket. No cdylib.

## Refreshing the vendored spec

Gitea ships **Swagger 2.0** at `/swagger.v1.json`; progenitor needs OpenAPI 3.0,
and a few constructs need normalizing beyond what the orca toolkit does today:

```sh
curl -s https://gitea.example/swagger.v1.json > specs/gitea.swagger2.json
npx -y swagger2openapi@7 specs/gitea.swagger2.json -o specs/gitea.openapi.json
python3 spec-tools/prep_spec.py specs/gitea.openapi.json
cargo build
```

`spec-tools/prep_spec.py` applies transforms the orca normalizer doesn't (yet) —
each is commented with a `TODO(orca)` pointing at the proper normalizer fix:
- multipart request bodies (component + paths) → `application/json` (binary→string),
  so the delegated-http profile never emits `Into<reqwest::Body>`;
- divergent multi-`2xx` responses collapsed to the representative bodied one;
- typed 4xx/5xx/`default` error responses stripped (they map to
  `UnexpectedResponse`; no operation is lost) to satisfy progenitor's
  single-response-type-per-bucket assertion — which fires because the normalizer
  doesn't resolve response-level `$ref`s before merging buckets.

Once those land in the orca toolkit (and the toolkit is cut as an independent
versioned release), this prep script retires.

## Development

Builds against the local in-tree toolkit via the `[patch]` in `.cargo/config.toml`
(expects the orca repo checked out at `../orca`). Without the patch,
`plugin-toolkit` resolves from the git branch pinned in `Cargo.toml` — soon to be
a pinned version from the Gitea Cargo registry.
