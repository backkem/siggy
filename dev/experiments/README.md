# siggy-experiments

The experiments of the security reviews (docs/security/threat-model-standalone.md,
Appendix B), as programs that anyone can run again against a release
`siggy-relay` on loopback. The reviewers' own drivers were throwaway; these do
the same things. They print measures and judge nothing: docs/security/README.md
§4.3 and §4.8 hold the numbers and what they mean.

`wt-flood` and `slow-body` start the relay as a child process and read its
memory and descriptors from `/proc`, so they run on Linux only. `verify-costs`
runs anywhere.

```sh
cargo build --release -p siggy-host-standalone -p siggy-experiments
target/release/wt-flood                    # B.1, about 40 s
target/release/slow-body                   # B.2, about 75 s
taskset -c 0 target/release/verify-costs   # B.3, on one core
```

`SIGGY_RELAY_BIN` names another relay binary (default `target/release/siggy-relay`).

| Program | Experiment | What it does |
|---|---|---|
| `wt-flood` | B.1, TM-F-01 | Opens a WebTransport Connect session, its auth stream with nothing written, then 95 bidirectional streams with up to 1 200 000 bytes each; for 1, 3 and 16 sessions from one source, then a 17th. Prints the credit granted and the relay's resident memory. |
| `slow-body` | B.2, TM-F-02 | 400 `POST /send` from one source with `Content-Length: 49000` and one body byte every 8 s, for 70 s, and an idle keep-alive connection after `GET /v1/info`. Prints which Sends were answered at once, which were taken and when they ended, and when the idle connection was closed. |
| `verify-costs` | B.3, TM-F-03, TM-F-05 | Calls the `pk` verifier directly: claim, verify (valid and forged), and the cached-credential proof check. (The reviewers also measured the `webauthn` scheme, removed since.) |

## The doorbell and the Workers host

`doorbell-abuse` holds the experiments of docs/security/doorbell-and-workers.md
(Appendix A). It runs against a relay that is already listening on loopback,
the standalone relay or the Workers host under `wrangler dev`
(hosts/cloudflare/README.md), makes its own `pk` rooms as any stranger can,
and prints what the relay did. It runs anywhere; `hold` binds loopback
addresses 127.0.0.2 and up, which Linux has.

```sh
cargo build --release -p siggy-host-standalone -p siggy-experiments
target/release/siggy-relay --ws-listen 127.0.0.1:18080 --trust-proxy loopback --no-wt --doorbell &
target/release/doorbell-abuse frames http://127.0.0.1:18080 connect '{"type":"ping"}' 2000   # A.1
target/release/doorbell-abuse rings http://127.0.0.1:18080 70                                # A.2
# A.3 needs --daily-allowance 100 on the relay; A.4 --max-connections 64 --max-listen-age 300.
target/release/doorbell-abuse allowance http://127.0.0.1:18080 200                           # A.3
target/release/doorbell-abuse hold http://127.0.0.1:18080 4 16 90                            # A.4
```

`--pow BITS` before the subcommand solves `pow` for every request. Against
the Workers host, run `wrangler dev` with `LOG_OBJECT_EVENTS=on` in
`.dev.vars`: each client frame a channel object handles is then a line
`a client frame` in its log.

| Subcommand | Experiment | What it does |
|---|---|---|
| `frames URL connect\|listen TEXT N` | A.1, #26, #33 | Opens one Connect or Listen and writes `N` text frames `TEXT` as fast as they go; prints how many were written, how many answered, and whether and how the relay closed the socket. |
| `rings URL SECS` | A.2, #32 | Listens as one peer and rings as the other once a second for `SECS` seconds; prints the rings accepted and refused, and the most accepted in any 60 s. |
| `allowance URL N` | A.3, #30 | Sends `N` `Info`, `N` `DoorbellInfo` and `N` Sends with a forged proof from one source, then a Listen and a Ring of a real room from another; prints the statuses. |
| `hold URL SOURCES PER_SOURCE SECS` | A.4, #29 | Opens `PER_SOURCE` Listens, each in a room of its own, from each of `SOURCES` loopback addresses, holds them `SECS` seconds, and tries a Connect from 127.0.0.200 at the start and at the end. |
