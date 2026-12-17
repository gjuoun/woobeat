# VOID — invalid run

2026-12-17. This run's labctl legs (koff/kon/wu) never established tunnels:
gen_lab_yaml piped the generated config into `docker exec` without `-i`,
so labctl saw an empty document and exited. wait_ping passed via the
underlay veth default route (10.191.0.1 is assigned in the server netns),
so iperf traffic bypassed WireGuard entirely (132 GB / 10 s on koff).
Only the knat leg measured a real tunnel.

Harness fixes: stdin via `docker exec -i`; readiness now requires route
via a wg device plus a fresh handshake (wait_tunnel in lib/legs.sh).
Numbers in this directory must not be cited as gate evidence.
