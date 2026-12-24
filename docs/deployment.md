# Deployment

One process, one SQLite file, and a web server in front that adds TLS.

Before you start:

- Servers accept only `https://`, and they sign the path of the address. Choose
  the address first: changing it later means that every operator has to change
  their configuration.
- The service connects to the addresses of listings, on any port. It has to
  reach the internet, and refuses private addresses by itself. If your network
  can also be reached by public addresses, block those in the firewall.
- You publish what others write, and you process data about them. Read
  [Privacy](privacy.md) first.

## Install

Build it with a current Rust toolchain and a C compiler:

```sh
cargo build --release --locked
sudo install -m 755 target/release/ferrixd-directory /usr/local/bin/
sudo useradd --system --home-dir /var/lib/ferrixd-directory --shell /usr/sbin/nologin ferrixd-directory
sudo install -m 644 deploy/directory.toml /etc/ferrixd-directory.toml
sudo install -m 644 deploy/ferrixd-directory.service /etc/systemd/system/
```

Edit `/etc/ferrixd-directory.toml`; [the file](../deploy/directory.toml) explains
each setting. Then:

```sh
ferrixd-directory --config /etc/ferrixd-directory.toml check
sudo systemctl enable --now ferrixd-directory
curl -i http://127.0.0.1:8080/health        # 204
```

## The web server in front

It has to pass on the path unchanged or without the path of `public_url`, and add
the address of the client to `X-Forwarded-For`. If it runs on another machine or
in a container, put its address into `trusted_proxies` and `bind` accordingly.

Caddy:

```text
directory.example {
    reverse_proxy 127.0.0.1:8080
}
```

nginx:

```nginx
server {
    listen 443 ssl;
    server_name directory.example;
    ssl_certificate     /etc/letsencrypt/live/directory.example/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/directory.example/privkey.pem;
    client_max_body_size 16k;
    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    }
}
```

The path of `public_url` can be anything but one the service uses itself, such as
`/v1` or `/stats`; `check` tells.

Turn its access log off for `/v1/heartbeat` and `/v1/listing`, or delete it within
7 days: the protocol wants the addresses of servers gone by then.

Never open the port of the service itself to the internet. It has no TLS and
leaves slow clients to the web server.

## Look after the listings

With `review = true`, a listing is public only after somebody looked at it, and
again after each change. The commands work on the database, also while the
service runs. Use the account of the service:

```sh
alias directory='sudo -u ferrixd-directory ferrixd-directory --config /etc/ferrixd-directory.toml'
directory list --pending
directory approve <instance> --version <version>
directory block spam.example --reason "advertising"      # with subdomains
directory block <instance>
directory blocks
directory unblock spam.example
directory delete <instance>                             # listing or heartbeat
```

`--version` refuses if the listing changed since you saw it. A block deletes what
is listed, and later reports get a 403.

Nothing tells you about new listings. A timer that mails the output of
`list --pending` is enough.

`list` also shows why an address is not verified:

| Problem | Usual reason |
| --- | --- |
| `the name does not resolve`, `… public address` | the address is wrong, or only for an internal network |
| `no connection`, `the TLS handshake failed` | the port is closed, or `tls` does not match it |
| `closed without a proof`, `no proof in time` | no ferrixd from 1.13 on, or its listing is off |
| `another server answers there` | the identity changed (`reset-id`, lost `state_file`); the old listing ends by itself |
| `the signature of the proof is wrong` | `address` was changed there, but the report with it is still to come |

Checks are repeated after 1, 2, 4… minutes, up to every hour.

## Backup and updates

```sh
sudo install -d -m 700 -o ferrixd-directory /var/backups/ferrixd-directory      # once
sudo -u ferrixd-directory sqlite3 /var/lib/ferrixd-directory/directory.sqlite3 ".backup /var/backups/ferrixd-directory/directory.sqlite3"
```

What was deleted is still in older backups: keep them for a few days only.
Without a backup, listings and heartbeats come back with the next reports,
within a week at most; approvals and blocks do not.

To update, replace the binary and restart. Servers that report meanwhile try
again after a minute.

## Test it with your own server

```toml
[reporting]
url = "https://directory.example"
state_file = "/var/lib/ferrixd/reporting.json"

[reporting.listing]
enabled = true
name = "Example"
address = "irc.example.org:6697"
```

The first report comes 30 seconds to 5 minutes after the start or `REHASH`.
`ferrixd ctl reporting status` on the server shows whether it was accepted; the
service answers what is wrong, but ferrixd only shows the status:

| Status | Meaning |
| --- | --- |
| 400 | a field breaks the limits of the protocol |
| 401 | the clock is off by more than 5 minutes, the signature does not fit `public_url`, or a token is needed |
| 403 | blocked |
| 409 | the clock went back, or a request was repeated |
| 429 | too many requests; it goes on by itself |
