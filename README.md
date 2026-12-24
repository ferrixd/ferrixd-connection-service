# ferrixd-connection-service

The directory service for [ferrixd](https://github.com/ferrixd/ferrixd). Servers
whose operators opted in announce themselves here. It

- shows a public list of servers, after checking that each address really
  belongs to the server that listed it;
- shows anonymous statistics from heartbeats;
- offers both as JSON: `/v1/listings` and `/v1/stats`.

It is one program with one SQLite file. **No public instance is running yet.**

- [Deployment](docs/deployment.md)
- [Privacy](docs/privacy.md)

## The contract

What servers send, and what this service checks, stores and deletes, is defined by
the [reporting protocol](https://github.com/ferrixd/ferrixd/blob/main/docs/reference/reporting-protocol.md)
in the ferrixd repository. This is **version 1**, which ferrixd sends since 1.13.
The protocol is documented there only, so that it cannot drift apart between two
repositories.

Why it is built that way:
[ADR 0008](https://github.com/ferrixd/ferrixd/blob/main/docs/adr/0008-reporting-protocol.md).

A change either side needs is made in this order:

1. a pull request against the protocol document in `ferrixd/ferrixd`;
2. the service, which must accept the old version for as long as supported
   ferrixd releases send it;
3. the server.

What the protocol leaves open is decided like this:

| Question | Answer |
| --- | --- |
| Review | by a person before a listing is shown and after each change, unless `review = false` |
| Certificates | any is accepted, since the signed proof says who answers; the list says if clients will not trust it |
| Verification | about every 12 hours; a listing without a proof for 24 hours is hidden until the next one |
| Limits | 120 reports per address and 30 per key an hour, 10 new keys per network a day |

## Development

```sh
cargo fmt --all --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
cargo build --release --locked
python3 scripts/e2e.py --ferrixd /path/to/ferrixd --directory target/release/ferrixd-directory
```

The last one takes some minutes: a real ferrixd lists itself, is verified,
approved, counted and removed.

| File | |
| --- | --- |
| `src/web.rs` | requests, their checks and the public data |
| `src/report.rs` | signatures and the limits of each field |
| `src/verify.rs` | connecting to a listed address and checking its proof |
| `src/store.rs` | the database and how long things stay in it |
| `src/stats.rs` | statistics without small groups |
| `src/address.rs`, `src/limits.rs` | public addresses, proxies, rate limits |
| `src/pages.rs` | the web pages |
