# torlook

torlook reads a Tor control port on this machine. It lists circuits, streams, and guards, reports findings from that state, looks up one relay in the consensus cache Tor already has, and reads allowlisted control commands.

It talks to a control port you can already reach. Bind the HTTP server to localhost.

## Build

```bash
go build -o torlook
```

## Config

Search order, first file that exists:

1. `./torlook.yaml`
2. `./config/torlook.yaml`
3. `~/.torlook.yaml`
4. `~/.config/torlook/config.yaml`
5. `/etc/torlook.yaml`

`--config` reads that file only and exits if it cannot.

```yaml
server:
  host: "127.0.0.1"
  port: 8080

tor:
  control_host: "127.0.0.1"
  control_port: 9051
  password: ""
  cookie_file: ""
  socks_port: 9050
  data_directory: ""
  connect_timeout: 10

auth:
  api_keys:
    - "replace-me"
```

The CLI runs without API keys. `torlook server` requires at least one.

If `password` is set, that password is used. If it is empty and `cookie_file` is set, torlook authenticates with the bytes of that file. If both are empty and `data_directory` is set, the cookie path is `data_directory/control_auth_cookie`. A configured cookie that cannot be read is an error. No other path is searched.

Environment variables use the `TORLOOK_` prefix. Dots in the key become underscores: `TORLOOK_TOR_CONTROL_PORT`, `TORLOOK_TOR_COOKIE_FILE`, `TORLOOK_AUTH_API_KEYS` (comma-separated).

## Commands

```bash
torlook analyze
torlook analyze circuits
torlook analyze streams
torlook analyze guards
torlook analyze config
torlook analyze status
torlook search moria1
torlook search $0123456789ABCDEF0123456789ABCDEF01234567
torlook debug events --seconds 5 --types NOTICE,WARN,ERR
torlook debug events --json --seconds 5 --types CIRC,STREAM,BUILDTIMEOUT_SET
torlook debug info version
torlook debug conf
torlook debug conf SocksPort
torlook debug bootstrap
torlook debug listeners
torlook debug orconns
torlook debug mappings
torlook debug names
torlook debug cbt
torlook debug signal NEWNYM
torlook server --host 127.0.0.1 --port 8080 --api-key replace-me
```

`analyze circuits` and `analyze streams` take `-v` to print the path or the isolation fields. Circuit lines include a close reason and conflux id when Tor sent them. `debug events` waits at most 60 seconds and at most 8 event types. `--json` prints one object per event. `debug names` lists info, event, and config names. `debug cbt` listens up to 15 seconds for one `BUILDTIMEOUT_SET`. Subscribing does not replay the current timeout. `debug signal` accepts `NEWNYM`, `RELOAD`, and `CLEARDNSCACHE`.

`--host`, `--port`, and `--api-key` on `server` apply only when you pass them.

## HTTP

Default listen address is `127.0.0.1:8080`. Send the API key in the `X-API-Key` header. A query-string key is ignored.

No key is required for `GET /health`, `GET /`, and `GET /static/*`.

```bash
curl -H "X-API-Key: replace-me" http://127.0.0.1:8080/api/v1/findings
curl -H "X-API-Key: replace-me" "http://127.0.0.1:8080/api/v1/search?q=moria1"
curl -H "X-API-Key: replace-me" -H "Content-Type: application/json" \
  -d '{"name":"NEWNYM"}' http://127.0.0.1:8080/api/v1/signal
```

| Method | Path | |
| --- | --- | --- |
| GET | `/health` | Process up. `tor_connected` is false when the control port is down. |
| GET | `/api/v1/circuits` | Circuits, with reason, conflux id, exit note, and notes |
| GET | `/api/v1/streams` | Streams, with reason, isolation fields, and notes. A SOCKS username is a boolean, not the value |
| GET | `/api/v1/guards` | Guards, annotated from the local consensus when bridges are off |
| GET | `/api/v1/status` | Version, auth method, bootstrap, traffic, `control_rtt_ms` |
| GET | `/api/v1/version` | Tor version |
| GET | `/api/v1/analyze` | Findings. `/findings` is the same report |
| GET | `/api/v1/search?q=` | One nickname or 40-hex fingerprint |
| GET | `/api/v1/bootstrap` | Bootstrap phase |
| GET | `/api/v1/listeners` | `net/listeners/*` |
| GET | `/api/v1/orconns` | OR connections |
| GET | `/api/v1/traffic` | Bytes, uptime, dormant |
| GET | `/api/v1/mappings` | Address mappings, capped at 200 lines |
| GET | `/api/v1/config?keys=` | Allowlisted GETCONF. Empty `keys` is the standard set |
| GET | `/api/v1/info?key=` | One allowlisted GETINFO key |
| GET | `/api/v1/events?seconds=&types=` | Control events, 1–60 seconds. `records` repeats each line with a 400-character raw field |
| GET | `/api/v1/capabilities` | `info/names`, `events/names`, and `config/names`, capped at 500 lines |
| POST | `/api/v1/reload` | `SIGNAL RELOAD` |
| POST | `/api/v1/rotate` | `SIGNAL NEWNYM` |
| POST | `/api/v1/signal` | JSON `{"name":"NEWNYM"}`. Also `RELOAD` and `CLEARDNSCACHE` |
| POST | `/api/v1/circuits/:id/close` | Close one circuit. `id` is digits only |

Refused before the control port is dialed: `SHUTDOWN`, `HALT`, `GETINFO config-text`, `downloads/bridge`, `hs/client/desc`, `hs/service/desc`, `dir/status/all`, `dir/server/all`, `GETCONF HashedControlPassword`, `HiddenServiceDir`, `ClientTransportPlugin`, `ServerTransportPlugin`, bridge lines, and any key outside the allowlists. There is no raw command endpoint. Bridge lines, transport arguments, and hidden-service directories are counted and not printed.

## Tests

```bash
go test ./...
```

GPLv3.
