//! Which of a program's own relays iroh uses, also in a browser. iroh picks
//! its home relay by how fast address discovery answered, not by whether
//! the relay works, and discovery may be another process than the relay. So
//! a home relay that stays gone is taken from iroh, until the one after it
//! is gone too: [`follow`].
//!
//! Relays that do not serve `/generate_204` on port 80, such as ones whose
//! port 80 only redirects to HTTPS, look like a captive portal to iroh. It
//! then forgets its home relay with every network report and changes
//! between them. Bind the endpoint with a `NetReportConfig` whose
//! `captive_portal_check` is `false`.

use std::sync::Arc;

use iroh::endpoint::RelayStatus;
use iroh::{Endpoint, RelayConfig, RelayUrl, Watcher as _};
use n0_future::time::{Duration, Instant, sleep_until};

/// When a relay is taken from iroh, and when iroh looks for one again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Times {
    /// A home relay that is not connected for this long is changed for
    /// another. Each home relay gets this long from when iroh chose it, and
    /// longer while none works: once each had its turn, twice as long per
    /// round, up to eight times.
    ///
    /// While iroh has no home relay, it is made to look for one after this
    /// long, and once more after twice as long. Then it looks by itself.
    pub gone: Duration,
}

impl Default for Times {
    fn default() -> Times {
        Times {
            gone: Duration::from_secs(10),
        }
    }
}

/// Gives `endpoint` the `relays` and follows its home relay, until the
/// endpoint closes.
///
/// Bind the endpoint with no relay
/// (`RelayMode::Custom(RelayMap::empty())`). Where the relays admit only
/// keys they know, call this once they know the endpoint's: iroh waits
/// longer after each refusal.
///
/// Where no relay answers at the start, iroh would look again only after 20
/// to 26 s. This makes it look twice before ([`Times::gone`]). After that,
/// as for a device that is offline for long, iroh looks at its own times,
/// and at once when the device's network changes.
pub async fn follow(endpoint: Endpoint, relays: Vec<RelayConfig>, times: Times) {
    for relay in &relays {
        insert(&endpoint, relay).await;
    }
    let mut statuses = endpoint.home_relay_status();
    let mut choice = Choice::new(relays.len(), Instant::now());
    loop {
        let homes = statuses.get();
        let connected = homes.iter().any(RelayStatus::is_connected);
        let home = homes.first().map(RelayStatus::url);
        let now = Instant::now();
        for change in choice.look(now, connected, home, times) {
            match change {
                // iroh makes a report on all its relays when it is given
                // one, also one that it has. A second one would make a
                // second report, which forgets the home that the first found.
                Change::Again => {
                    if let Some(relay) = relays.first() {
                        insert(&endpoint, relay).await;
                    }
                }
                Change::Back(url) => {
                    if let Some(relay) = relays.iter().find(|r| r.url == url) {
                        insert(&endpoint, relay).await;
                    }
                }
                Change::Out(url) => {
                    tracing::info!(
                        relay = %url,
                        "no connection to the relay; trying another"
                    );
                    endpoint.remove_relay(&url).await;
                }
            }
        }
        let wake = choice.wake(times);
        // `statuses` does not end with the endpoint: this holds one itself.
        tokio::select! {
            changed = statuses.updated() => if changed.is_err() { return },
            () = endpoint.closed() => return,
            () = async {
                match wake {
                    Some(at) => sleep_until(at).await,
                    None => std::future::pending().await,
                }
            } => {}
        }
    }
}

async fn insert(endpoint: &Endpoint, relay: &RelayConfig) {
    endpoint
        .insert_relay(relay.url.clone(), Arc::new(relay.clone()))
        .await;
}

/// What to change of iroh's relays.
#[derive(Debug, PartialEq, Eq)]
enum Change {
    Back(RelayUrl),
    Out(RelayUrl),
    /// iroh has all of them, and no home: it looks again which answer.
    Again,
}

/// How often iroh is made to look for a home relay while it has none. It
/// also does so by itself, so a device that is offline for long asks no more
/// often than any other.
const LOOKS: u32 = 2;

/// Which relays iroh has.
#[derive(Debug)]
struct Choice {
    /// How many there are.
    relays: usize,
    /// The one iroh chose, if any.
    home: Option<RelayUrl>,
    /// Since when that one is not connected.
    gone: Option<Instant>,
    /// Those taken from iroh.
    out: Vec<RelayUrl>,
    /// How often one was taken since one was last connected.
    failed: usize,
    /// How often iroh was made to look since it has no home.
    looks: u32,
}

impl Choice {
    fn new(relays: usize, now: Instant) -> Choice {
        Choice {
            relays,
            home: None,
            gone: Some(now),
            out: Vec::new(),
            failed: 0,
            looks: 0,
        }
    }

    /// How long a home relay may be gone. When all relays are, so they are
    /// for every endpoint: each change costs new connections and a new
    /// address to publish. Without a home: until iroh is to look again.
    fn patience(&self, times: Times) -> Duration {
        let rounds = self.failed / self.relays.max(1);
        times.gone * (1 << rounds.min(3)) * (1 << self.looks)
    }

    /// What to change `now`, with the relay iroh chose and whether it is
    /// connected. While that one works, nothing: the others are not better.
    fn look(
        &mut self,
        now: Instant,
        connected: bool,
        home: Option<&RelayUrl>,
        times: Times,
    ) -> Vec<Change> {
        if self.home.as_ref() != home {
            // Also from none, as after a time offline: the new one had no
            // time to connect yet.
            self.home = home.cloned();
            self.gone = None;
            self.looks = 0;
        }
        if connected {
            self.gone = None;
            self.failed = 0;
            return Vec::new();
        }
        if self.looks >= LOOKS {
            return Vec::new();
        }
        let patience = self.patience(times);
        if now < *self.gone.get_or_insert(now) + patience {
            return Vec::new();
        }
        self.gone = Some(now);
        // iroh may name one that is out until its next report.
        if home.is_some_and(|home| self.out.contains(home)) {
            return Vec::new();
        }
        let mut changes = Vec::new();
        // Without a home there is none to blame, and when the last one is
        // gone too, any of the others may work again. They come back first:
        // iroh is never without a relay.
        if home.is_none() || self.out.len() + 1 >= self.relays {
            changes.extend(self.out.drain(..).map(Change::Back));
        }
        if home.is_none() {
            // The network was away, not the relays.
            self.failed = 0;
            self.looks += 1;
            // iroh looks for a home only in its reports. After one that no
            // relay answered within 3 s, it waits 20 to 26 s for the next.
            // One that comes back makes a report too.
            if changes.is_empty() && self.relays > 0 {
                changes.push(Change::Again);
            }
        }
        if self.relays > 1
            && let Some(home) = home
        {
            self.failed += 1;
            changes.push(Change::Out(home.clone()));
            self.out.push(home.clone());
        }
        changes
    }

    /// When to look again, if nothing happens before.
    fn wake(&self, times: Times) -> Option<Instant> {
        if self.looks >= LOOKS {
            return None;
        }
        self.gone.map(|since| since + self.patience(times))
    }
}

#[cfg(test)]
mod tests {
    use iroh::endpoint::{NetReportConfig, presets};
    use iroh::{Endpoint, RelayConfig, RelayMap, RelayMode, RelayUrl};
    use n0_future::time::{Duration, Instant};
    use tokio::net::TcpListener;

    use super::{Change, Choice, Times, follow};

    const ONE: &str = "https://one.test/";
    const TWO: &str = "https://two.test/";
    const THREE: &str = "https://three.test/";

    /// A [`Choice`] with the seconds since its start for a clock.
    struct Run {
        start: Instant,
        choice: Choice,
    }

    impl Run {
        fn new(relays: usize) -> Run {
            let start = Instant::now();
            Run {
                start,
                choice: Choice::new(relays, start),
            }
        }

        /// The changes at `at` seconds, with `home` connected or not.
        fn look(&mut self, at: f64, home: Option<&str>, connected: bool) -> Vec<Change> {
            let now = self.start + Duration::from_secs_f64(at);
            let home: Option<RelayUrl> = home.map(url);
            self.choice
                .look(now, connected, home.as_ref(), Times::default())
        }

        /// When it looks again by itself, in seconds.
        fn wake(&self) -> Option<f64> {
            let wake = self.choice.wake(Times::default())?;
            Some((wake - self.start).as_secs_f64())
        }
    }

    fn url(relay: &str) -> RelayUrl {
        relay.parse().unwrap()
    }

    fn back(relay: &str) -> Change {
        Change::Back(url(relay))
    }

    fn out(relay: &str) -> Change {
        Change::Out(url(relay))
    }

    #[test]
    fn a_relay_gone_for_10_s_is_out_until_the_other_is_gone() {
        let mut run = Run::new(2);
        assert_eq!(run.look(1.0, Some(ONE), true), []);
        assert_eq!(run.wake(), None);

        // Gone for a moment.
        assert_eq!(run.look(100.0, Some(ONE), false), []);
        assert_eq!(run.wake(), Some(110.0));
        assert_eq!(run.look(109.0, Some(ONE), true), []);
        // And for longer.
        assert_eq!(run.look(200.0, Some(ONE), false), []);
        assert_eq!(run.look(209.0, Some(ONE), false), []);
        assert_eq!(run.look(210.0, Some(ONE), false), [out(ONE)]);
        // While the other one works, nothing changes, nor is it looked at.
        assert_eq!(run.look(211.0, Some(TWO), true), []);
        assert_eq!(run.wake(), None);
        assert_eq!(run.look(5000.0, Some(TWO), true), []);
        // Then that one is gone.
        assert_eq!(run.look(6000.0, Some(TWO), false), []);
        assert_eq!(run.look(6010.0, Some(TWO), false), [back(ONE), out(TWO)]);
    }

    /// Whichever works first again is found, later the longer both are gone.
    #[test]
    fn with_both_gone_they_take_turns() {
        let mut run = Run::new(2);
        assert_eq!(run.look(0.0, Some(ONE), false), []);
        assert_eq!(run.look(10.0, Some(ONE), false), [out(ONE)]);
        assert_eq!(run.look(11.0, Some(TWO), false), []);
        assert_eq!(run.look(21.0, Some(TWO), false), [back(ONE), out(TWO)]);
        // Each had its turn: 20 s, then 40, then 80 and no more.
        let (mut at, mut home, mut other) = (22.0, ONE, TWO);
        for wait in [20.0, 20.0, 40.0, 40.0, 80.0, 80.0, 80.0, 80.0] {
            assert_eq!(run.look(at, Some(home), false), []);
            assert_eq!(run.wake(), Some(at + wait));
            assert_eq!(run.look(at + wait - 1.0, Some(home), false), []);
            assert_eq!(
                run.look(at + wait, Some(home), false),
                [back(other), out(home)]
            );
            at += wait + 1.0;
            (home, other) = (other, home);
        }
        // One works for a moment: 10 s again.
        assert_eq!(run.look(at, Some(home), true), []);
        assert_eq!(run.look(at + 1.0, Some(home), false), []);
        assert_eq!(run.wake(), Some(at + 11.0));
    }

    /// After both were gone for long, the network goes away and comes back.
    #[test]
    fn no_home_forgets_what_failed() {
        let mut run = Run::new(2);
        assert_eq!(run.look(0.0, Some(ONE), false), []);
        assert_eq!(run.look(10.0, Some(ONE), false), [out(ONE)]);
        assert_eq!(run.look(11.0, Some(TWO), false), []);
        assert_eq!(run.look(21.0, Some(TWO), false), [back(ONE), out(TWO)]);
        assert_eq!(run.look(22.0, None, false), []);
        assert_eq!(run.look(42.0, None, false), [back(TWO)]);
        assert_eq!(run.look(500.0, Some(ONE), false), []);
        assert_eq!(run.wake(), Some(510.0));
    }

    /// It holds an endpoint, so nothing else would end it.
    #[tokio::test]
    async fn it_ends_when_the_endpoint_closes() {
        let endpoint = Endpoint::builder(presets::Minimal)
            .relay_mode(RelayMode::Custom(RelayMap::empty()))
            .bind()
            .await
            .unwrap();
        let follow = tokio::spawn(follow(endpoint.clone(), Vec::new(), Times::default()));
        tokio::task::yield_now().await;
        endpoint.close().await;
        tokio::time::timeout(Duration::from_secs(5), follow)
            .await
            .unwrap()
            .unwrap();
    }

    /// The network was away: iroh had no home relay, and the one it finds
    /// gets its time to connect.
    #[test]
    fn a_home_after_a_long_time_without_one_stays() {
        let mut run = Run::new(2);
        assert_eq!(run.look(1.0, Some(ONE), true), []);
        assert_eq!(run.look(30.0, Some(ONE), false), []);
        assert_eq!(run.look(40.0, Some(ONE), false), [out(ONE)]);
        assert_eq!(run.look(41.0, None, false), []);
        // iroh gets to choose from both, and is made to look once more.
        assert_eq!(run.look(51.0, None, false), [back(ONE)]);
        assert_eq!(run.look(70.0, None, false), []);
        assert_eq!(run.look(71.0, None, false), [Change::Again]);
        assert_eq!(run.wake(), None);
        assert_eq!(run.look(3600.0, None, false), []);
        assert_eq!(run.look(3605.0, Some(TWO), false), []);
        assert_eq!(run.wake(), Some(3615.0));
        assert_eq!(run.look(3605.3, Some(TWO), true), []);
    }

    /// The same at the start: no relay answered iroh's first report. It is
    /// to look again after 10 s, and not only after its own 20 to 26 s, and
    /// after 20 s more. Then it is left to look by itself.
    #[test]
    fn without_a_home_iroh_is_made_to_look_twice() {
        for relays in [1, 2] {
            let mut run = Run::new(relays);
            assert_eq!(run.look(0.0, None, false), []);
            assert_eq!(run.wake(), Some(10.0));
            assert_eq!(run.look(9.0, None, false), []);
            assert_eq!(run.look(10.0, None, false), [Change::Again]);
            assert_eq!(run.wake(), Some(30.0));
            assert_eq!(run.look(29.0, None, false), []);
            assert_eq!(run.look(30.0, None, false), [Change::Again]);
            assert_eq!(run.wake(), None);
            assert_eq!(run.look(3600.0, None, false), []);
            // The network is there: iroh found a home, which gets its time.
            assert_eq!(run.look(3700.0, Some(ONE), false), []);
            assert_eq!(run.wake(), Some(3710.0));
            assert_eq!(run.look(3700.1, Some(ONE), true), []);
        }
    }

    /// No relay says anything. A look asks both of them, once: iroh makes
    /// one report, which takes 3 s, and no second one after it. The clock
    /// stands still while anything is under way, so nothing here depends on
    /// the computer's speed.
    #[tokio::test(start_paused = true)]
    async fn a_look_asks_each_relay_in_one_report() {
        let mut net_report = NetReportConfig::default();
        net_report.captive_portal_check = false;
        let endpoint = Endpoint::builder(presets::Minimal)
            .relay_mode(RelayMode::Custom(RelayMap::empty()))
            .net_report_config(net_report)
            .bind()
            .await
            .unwrap();
        let mut relays = Vec::new();
        let mut silent = Vec::new();
        for _ in 0..2 {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}/", listener.local_addr().unwrap());
            relays.push(RelayConfig::new(url.parse().unwrap(), None));
            silent.push(listener);
        }
        let start = Instant::now();
        let follows = tokio::spawn(follow(endpoint.clone(), relays, Times::default()));
        let [one, two] = silent.try_into().unwrap();
        let (one, two) = tokio::join!(asked(one, start), asked(two, start));
        // The first look is after 10 s; iroh's own comes after 20 or more.
        assert_eq!((one, two), (vec![10], vec![10]));
        follows.abort();
        endpoint.close().await;
    }

    /// The seconds from 8 to 20 after `start` in which someone connects to
    /// `relay`, which never answers.
    async fn asked(relay: TcpListener, start: Instant) -> Vec<u64> {
        let mut open = Vec::new();
        let mut seconds = Vec::new();
        let until = start + Duration::from_secs(20);
        while let Ok(client) = tokio::time::timeout_at(until, relay.accept()).await {
            open.push(client.unwrap());
            seconds.push(start.elapsed().as_secs());
        }
        seconds.retain(|second| *second >= 8);
        seconds.dedup();
        seconds
    }

    /// iroh changes by itself, just before this would.
    #[test]
    fn a_home_that_changes_at_9_9_s_stays() {
        let mut run = Run::new(2);
        assert_eq!(run.look(1.0, Some(ONE), true), []);
        assert_eq!(run.look(100.0, Some(ONE), false), []);
        assert_eq!(run.look(109.9, Some(TWO), false), []);
        assert_eq!(run.look(110.0, Some(TWO), false), []);
        assert_eq!(run.wake(), Some(119.9));
        assert_eq!(run.look(110.1, Some(TWO), true), []);
    }

    /// The relays restart in turn: the first relay runs again when the second stops.
    #[test]
    fn a_rolling_restart_costs_10_s_each() {
        let mut run = Run::new(2);
        assert_eq!(run.look(1.0, Some(ONE), true), []);
        assert_eq!(run.look(30.0, Some(ONE), false), []);
        assert_eq!(run.look(40.0, Some(ONE), false), [out(ONE)]);
        assert_eq!(run.look(41.0, Some(TWO), true), []);
        assert_eq!(run.look(50.0, Some(TWO), false), []);
        assert_eq!(run.look(60.0, Some(TWO), false), [back(ONE), out(TWO)]);
        assert_eq!(run.look(61.0, Some(ONE), true), []);
    }

    /// iroh still names a relay that is out until its next report.
    #[test]
    fn a_relay_goes_out_once() {
        let mut run = Run::new(2);
        assert_eq!(run.look(0.0, Some(ONE), false), []);
        assert_eq!(run.look(10.0, Some(ONE), false), [out(ONE)]);
        assert_eq!(run.look(20.0, Some(ONE), false), []);
        assert_eq!(run.look(21.0, Some(TWO), false), []);
        assert_eq!(run.look(31.0, Some(TWO), false), [back(ONE), out(TWO)]);
    }

    /// Those that are out come back only when no other is left to try.
    #[test]
    fn each_of_three_gets_its_turn() {
        let mut run = Run::new(3);
        assert_eq!(run.look(0.0, Some(ONE), false), []);
        assert_eq!(run.look(10.0, Some(ONE), false), [out(ONE)]);
        assert_eq!(run.look(11.0, Some(TWO), false), []);
        assert_eq!(run.look(21.0, Some(TWO), false), [out(TWO)]);
        assert_eq!(run.look(22.0, Some(THREE), false), []);
        assert_eq!(
            run.look(32.0, Some(THREE), false),
            [back(ONE), back(TWO), out(THREE)]
        );
    }

    #[test]
    fn a_single_relay_stays() {
        let mut run = Run::new(1);
        assert_eq!(run.look(0.0, Some(ONE), false), []);
        assert_eq!(run.look(10.0, Some(ONE), false), []);
        assert_eq!(run.wake(), Some(20.0));
    }
}
