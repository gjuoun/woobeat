# wireguard-lab

Experimental WireGuard client backend for macOS, built to be read and modified: a Go module
that embeds [wireguard-go](https://git.zx2c4.com/wireguard-go) behind a wg-quick style
config file, creates a \`utun\` interface, and routes traffic by destination CIDR
(tunnel CIDRs go through the tunnel, everything else stays direct).

Status: skeleton under active build (see \`docs/\` and \`experiments/\`). No protocol is
invented here: the data plane is the stock WireGuard protocol implementation, and
censorship resistance is left to an outer carrier measured in \`experiments/\`.

## Layout

- \`cmd/labctl\` — the CLI: \`up\`, \`down\`, \`serve\`.
- \`internal/config\` — wg-quick \`.conf\` parser (\`[Interface]\` / \`[Peer]\`).
- \`internal/wg\` — embedded wireguard-go device, utun bring-up, CIDR routes, state file.
- \`internal/rules\` — destination-CIDR split decisions and the per-app hook interface.
- \`internal/api\` — local control API (\`/healthz\` today, draft in \`docs/control-api.md\`).
- \`experiments/\` — measured notes; numbers come from runs on this machine, not from docs.

## Running

Bringing a tunnel up needs root (the \`utun\` device and \`route\` changes are privileged):

```sh
sudo ./labctl up -c configs/lab.conf   # foreground; Ctrl-C tears down routes + device
sudo ./labctl down                     # or tear down from the recorded state file
```

Non-root runs never fail silently: they print the reason and the exact command to run, then
exit \`77\` so scripts can tell "needs sudo" apart from "broken".

The control API needs no privileges:

```sh
./labctl serve -addr 127.0.0.1:9127
curl -s http://127.0.0.1:9127/healthz   # {"status":"ok"}
```

## Gate

```sh
go build ./... && go vet ./... && go test ./... && gofmt -l .   # gofmt prints nothing
```

## License provenance

This repository is MIT. Components it links against or shells out to keep their own terms:

| Component | License | How it is used here |
|---|---|---|
| wireguard-go (\`golang.zx2c4.com/wireguard\`) | MIT | linked into \`labctl\` as the data plane |
| wireguard-tools (\`wg\`, \`wg-quick\`) | GPL-2.0 | config format only; invoked inside the throwaway e2e container |
| sing-box | GPL-3.0 (incl. upstream) | external experiment binary only — never linked, never committed |
| boringtun | BSD-3-Clause | documented Rust alternative, not built this round |
| wireproxy | ISC | documented downgrade path if embedding TUN is blocked on the host |

GPL components stay quarantined in the experiment layer or inside disposable containers; the
core (\`cmd/\`, \`internal/\`) links only MIT code.
