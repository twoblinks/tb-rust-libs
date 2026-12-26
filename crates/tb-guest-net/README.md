# tb-guest-net

A guest VM's network for a page that runs the VM in the browser: the
guest's TCP connections, carried on a WebSocket, leave from the relay's
process, to the hosts a policy allows. IPv4 and TCP only. A web service
serves each relay on a WebSocket route of its own (such as `/wisp` and
`/net/qemu`).

| Relay | Guest | What |
|---|---|---|
| [`serve_wisp`](src/wisp.rs) | aarch64 (unkernel) | Wisp v1: each TCP connection a stream of the WebSocket; the relay looks names up and connects |
| [`serve_qemu`](src/qemu.rs) | x86_64 (QEMU) | QEMU's socket netdev: Ethernet frames, with a network stack in the relay (router, DHCP, DNS for `A`, TCP through smoltcp) |

```rust
let relay = Arc::new(Relay::new(policy, Limits::default(), now)); // now: fn() -> u64, Unix seconds
// Per WebSocket, before the upgrade (`429` when it is `None`):
let admission = relay.admit(&label).ok_or(TooMany)?;
let owner = Owner { label, expires: Some(session_end) };          // None: never
// Then on the upgraded socket:
serve_wisp(socket, relay, owner, local, admission).await;          // local: Option<Arc<dyn Local>>
serve_qemu(socket, relay, owner, admission).await;
```

- `Policy`: where the relays connect (`allows` an address, `allows_ip`
  for the name server's answers, `allows_port` before a lookup).
  `PublicPolicy` is the public internet: outside `NON_PUBLIC` (private,
  shared address space `100.64.0.0/10`, loopback, link-local, multicast,
  reserved, documentation) and `denied_cidrs`, but in `allowed_cidrs`, on
  any port but `denied_ports` (SMTP by default). `https_cidrs` are
  exceptions to `denied_cidrs` on port 443 alone.
- `Local`: names the Wisp relay serves itself, per WebSocket, as an
  in-memory pipe and a future that serves its other end (such as a proxy
  that the guest reaches at a name of its own, `proxy.internal:8080`).
- `Limits`: WebSocket connections, streams (Wisp's and the qemu guests'
  TCP connections) and name lookups, of the relay, per owner (by
  `Owner::label`) and per WebSocket; `Limits::default()` has the crate's
  constants (`MAX_SOCKETS` and the others). The
  per-stream limits (credit, packet size, timeouts) are the crate's.
- The log: a line per WebSocket and per stream, with the owner's label as
  `sub`, the host, port, bytes and how it ended; never the bytes. The
  WebSocket's last line is `network: disconnected` (`network (qemu):
  disconnected`) with its totals.
