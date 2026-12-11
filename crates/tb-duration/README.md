# tb-duration

Durations in configuration files as `std::time::Duration`, parsed with
jiff: `"30s"`, `"5m"`, `"1h 30m"`, `"3d"`, `"2 weeks"`, or ISO 8601
(`"PT5M"`).

- Days are 24 hours, weeks 7 days. Fractions work below days (`"1.5h"`).
- A bare `"0"` is zero; any other number needs a unit.
- Refused: months and years (their length is not fixed), fractional days
  or weeks, a unit twice or out of order (`"30m1h"`), a comma (jiff would
  read `"5,000s"` as 5 s), negative durations and more than jiff's limits
  (about 20,000 years).
- `display` writes `"1h 30m"`, `"3d"`, `"250ms"`, which `parse` reads back.

```rust
#[derive(serde::Deserialize)]
struct Config {
    #[serde(default = "default_every", with = "tb_duration::serde::required")]
    every: Duration,
    #[serde(default, with = "tb_duration::serde::optional")]
    after: Option<Duration>,
}
```
