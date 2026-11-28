# Governor v0 deployment material (RB-11, D-11)

Generic material for the deployment tree. Placeholders only: `<DEPLOY_ROOT>` is the deployment directory,
`<REVIEWED_SHA>` the reviewed commit, `<CORE_ADDRESS>` the core's address on the gateway allow-list.
Nothing here names a host, an operator or a credential value.

| File | What it is |
|---|---|
| `gateway-write-locations.conf` | the three POST-only `location =` blocks, inserted before the catch-all 404 |
| `compose.governor.overlay.yml` | the source service's governor-credential bind (alone, read-only, `create_host_path: false`) |
| `config.governor.example.json` | the `governor` block added to the deployment `config.json` beside `kf` |
| `preflight_governor.py` | read-only checks: config, rendered compose, credential file, gateway (census C5) |

## DEV sequence (C.17: DEV first, a disposable broker, never the live vault)

1. **Image.** Build from the reviewed commit with the repository Dockerfile, then pin by ID:
   `git -C <clone> archive <REVIEWED_SHA> | docker build --label org.opencontainers.image.revision=<REVIEWED_SHA> -t relaybrain:dev-<short> -`;
   `docker image inspect relaybrain:dev-<short> --format '{{.Id}}'` -> `image: sha256:<id>`, `pull_policy: never`.
2. **Broker.** The Governor writes to, and reads back from, the broker named by `kf.broker_url`. The live
   broker gets no DEV relay context (the at-most-one invariant, C.17), so on DEV `kf.broker_url` must name
   a DISPOSABLE broker (Knowledge Fabric 0.10.0 with a scratch vault and one `relay` context), either for
   the DEV source itself or for a second DEV source started for the drill. That choice belongs to the
   deployment owner; the Governor refuses to start with a write credential equal to the read credential.
3. **Credential.** Install the disposable broker's relay credential at `<DEPLOY_ROOT>/kf-governor/credential`
   (regular file, owned by the source uid, mode 0400). Apply `compose.governor.overlay.yml`.
4. **Config.** Add the `governor` block (`config.governor.example.json`) to the deployment `config.json`.
5. **Gateway.** Insert `gateway-write-locations.conf` into the gateway's server block before the catch-all.
6. **Preflight.** `docker compose -p <project> -f <compose> config --format json > /tmp/compose.json`, then
   `python3 -I preflight_governor.py --config <DEPLOY_ROOT>/source-config/config.json --compose-json /tmp/compose.json --nginx <DEPLOY_ROOT>/gateway/nginx.conf --credential <DEPLOY_ROOT>/kf-governor/credential [--allow <CORE_ADDRESS>] [--strict]`.
   Every line PASS (PENDING only for a credential not yet installed).
7. **Up and read back.** Recreate the source and the gateway; read back the served image ID, the five
   locations (`location =` count) and `POST /knowledge/write/propose` without a channel bearer -> 401.
8. **Drills.** G1-G6 from the core through the gateway, against the disposable broker.

## PROD sequence (C.17, after the KF broker release and owner hand H-G1)

Snapshots and backups first; the KF broker release with the relay class; H-G1 (the Governor credential
minted and its contexts entry added); then this repository's release with steps 1, 3-7 above against the
PROD tree with `--allow <CORE_ADDRESS> --strict`; then the core release and the owner hands H-G2..H-G4.
Rollback, cheapest first: remove the three locations and recreate the gateway (writes unreachable); remove
the `governor` block and recreate the source (routes absent); restore the previous image ID.
