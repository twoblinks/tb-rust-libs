# tb-iroh-relays

Which of a program's own relays an [iroh](https://github.com/n0-computer/iroh)
endpoint uses. iroh picks its home relay by how fast address discovery
answered, not by whether the relay works. Where discovery is another
process than the relay, an endpoint can stay with a relay that is gone.
This takes such a relay from iroh, which then uses another one.

```rust
let endpoint = Endpoint::builder(presets::Minimal)
    .relay_mode(RelayMode::Custom(RelayMap::empty()))
    .bind()
    .await?;
tokio::spawn(tb_iroh_relays::follow(endpoint.clone(), relays, Times::default()));
```

- `follow(endpoint, relays, times)` gives the endpoint its relays and runs
  until the endpoint closes. Where the relays admit only keys they know,
  call it once they know the endpoint's: iroh waits longer after each
  refusal.
- A home relay that is not connected for `Times::gone` (10 s) is taken out.
  It comes back once no other is left to try. While a relay works, nothing
  changes. With all gone they take turns, for 10 s each, then 20, 40 and
  at most 80. A single relay always stays.
- While iroh has no home relay, since none answered its last report, it is
  made to look again after `Times::gone` (10 s), and once more 20 s later,
  each time with one report on all relays. By itself it waits 20 to 26 s
  after a report: a network that is slow for the first seconds would cost
  half a minute. After the second look iroh is left to its own times, so a
  device that stays offline is no busier than without this. It finds its
  relay at once when the device's network changes, else within half a
  minute.
- A change is logged at INFO, with the target `tb_iroh_relays`.
- It compiles for `wasm32-unknown-unknown` too.
- iroh is taken without its default features: the program names those it
  needs in its own `[dependencies]`, one of them for TLS (`tls-aws-lc-rs`,
  `tls-ring`). The program's iroh must be of the same major version.

## Relays without a captive portal check

iroh looks for a captive portal by asking `/generate_204` on port 80 of the
relays. Where that port only redirects to HTTPS, iroh takes the redirect
for a portal, forgets its home relay with every network report and changes
between the relays. Turn the check off when binding the endpoint:

```rust
let mut net_report = NetReportConfig::default();
net_report.captive_portal_check = false;
let builder = builder.net_report_config(net_report);
```
