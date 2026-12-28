//! The verdict engine: the one component that *interprets* what the collectors
//! measure. [`evaluate`] is a pure read of [`AppState`] producing a [`Triage`] —
//! every subsystem's status (healthy rungs included, so the conclusion is
//! auditable) plus ranked problem [`Finding`]s. [`VerdictState`] applies
//! hysteresis on top so the footer verdict doesn't flap on a single lost packet.
//!
//! Nothing here suppresses anything: simultaneous causes are all reported, and
//! contradictory evidence lowers confidence rather than picking a side. Caveat
//! findings (machine load, VPN) are co-reported but never rank above network
//! causes — a busy CPU doesn't disprove a dead gateway.

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use crate::app::{AppState, LinkMedium, TargetStat};

/// The one rulebook. The TUI's colour helpers, the triage ladder, and doctor
/// mode all judge against these, so they can never disagree.
pub mod thresholds {
    /// Packet loss that colours yellow / raises a Warn.
    pub const LOSS_WARN_PCT: f64 = 1.0;
    /// Packet loss that colours red / raises a finding.
    pub const LOSS_BAD_PCT: f64 = 5.0;
    /// Recent loss above this reads as "unresponsive" rather than "degraded".
    pub const LOSS_DOWN_PCT: f64 = 50.0;
    pub const RTT_WARN_MS: f64 = 50.0;
    pub const RTT_BAD_MS: f64 = 150.0;
    pub const DNS_WARN_MS: f64 = 30.0;
    pub const DNS_BAD_MS: f64 = 120.0;
    /// Bufferbloat grade steps (Waveform/Cloudflare scale):
    /// excellent < 5 ≤ good < 30 ≤ moderate < 60 ≤ poor < 200 ≤ bad.
    pub const BLOAT_STEPS_MS: [f64; 4] = [5.0, 30.0, 60.0, 200.0];
    /// Bufferbloat magnitude that earns a finding (the "moderate" step).
    pub const BLOAT_FINDING_MS: f64 = 60.0;
    /// Absolute performance steps for [`super::Performance`] — the boundaries
    /// into good / fair / poor (below the first is excellent), judged on the
    /// median across anchors. Universal scale, no baseline involved: ~50 ms
    /// is transatlantic fibre, ~300 ms is satellite territory.
    pub const PERF_LATENCY_STEPS_MS: [f64; 3] = [50.0, 150.0, 300.0];
    /// Jitter on the same ladder: video calls degrade visibly past ~30 ms
    /// and fall apart near 80.
    pub const PERF_JITTER_STEPS_MS: [f64; 3] = [10.0, 30.0, 80.0];
    /// Loss on the same ladder: interactive traffic feels 2%, 5% breaks it.
    pub const PERF_LOSS_STEPS_PCT: [f64; 3] = [0.5, 2.0, 5.0];
    pub const USAGE_WARN_PCT: f32 = 60.0;
    pub const USAGE_BAD_PCT: f32 = 85.0;
    pub const RSSI_WEAK_DBM: i32 = -75;
    pub const RSSI_BAD_DBM: i32 = -82;
    /// Below this the radio itself is almost certainly the problem.
    pub const RSSI_AWFUL_DBM: i32 = -85;
    pub const SNR_MIN_DB: i32 = 15;
    /// Interface errors as a share of frames, judged over the last
    /// `LinkErrors::WINDOW_SECS` and only once `LinkErrors::MIN_FRAMES` have
    /// passed. A wire should run at zero: carrier gear alarms "signal
    /// degrade" from about one frame in a thousand, and at one in a hundred
    /// the link is already losing traffic before IP sees it. A radio counts
    /// decryption failures and edge-of-range frames as errors too, so the
    /// same lines would cry wolf there; the practice among people who
    /// monitor access points is a few percent before anyone looks.
    pub const WIRED_ERR_WARN_PCT: f64 = 0.1;
    pub const WIRED_ERR_BAD_PCT: f64 = 1.0;
    pub const WIFI_ERR_WARN_PCT: f64 = 2.5;
    pub const WIFI_ERR_BAD_PCT: f64 = 5.0;
    /// System clock offsets: a note from here, a finding from the second —
    /// certificate checks tolerate minutes, not much more, and time-based
    /// logins (TOTP) far less.
    pub const CLOCK_WARN_MS: f64 = 30_000.0;
    pub const CLOCK_BAD_MS: f64 = 300_000.0;
    pub const CPU_HOT_PCT: f32 = 90.0;
    pub const MEM_HOT_PCT: f32 = 90.0;
    /// Outcomes considered for *detection*. The user's stats window can look
    /// back as far as 15 minutes; 20 reacts inside half a minute.
    pub const RECENT: usize = 20;
    /// Below this many outcomes a probe has no opinion, only noise.
    pub const MIN_SAMPLES: usize = 5;
    /// The same for a resolver — probed every 5 s, so three is fifteen seconds.
    pub const DNS_MIN_SAMPLES: usize = 3;
    /// A resolver-probe outage or hijack must persist this long before it is
    /// a finding; see [`crate::app::DNS_RECENT`] for the window it is judged in.
    pub const DNS_FAIL_PCT: f64 = 50.0;
    /// RTT counts as inflated above `max(factor × idle floor, this floor)`.
    /// The absolute floor carries most of the weight: Wi-Fi gateways with a
    /// 2 ms idle floor routinely drift into the 30s on a *good* network
    /// (power save, airtime scheduling), so anything below ~60 ms of mean is
    /// weather, not a finding.
    pub const RTT_INFLATED_FLOOR_MS: f64 = 60.0;
    pub const RTT_INFLATED_FACTOR: f64 = 3.0;
    /// A "bad" loss reading needs at least this many lost packets in the
    /// recent window — 1 of 20 is exactly LOSS_BAD_PCT, and one dropped ping
    /// is not an outage.
    pub const LOSS_MIN_LOST: usize = 2;
    /// Loss grading against a learned normal: within this factor of the
    /// location's usual loss is fine, up to LOSS_NORMAL_BAD_FACTOR is a
    /// caution, beyond is bad. Mirrors the relative RTT bands — a plane or
    /// hotel network runs 20–40% ICMP loss as its permanent weather, and
    /// judging it by office-LAN absolutes paints a working link solid red.
    pub const LOSS_NORMAL_WARN_FACTOR: f64 = 1.5;
    pub const LOSS_NORMAL_BAD_FACTOR: f64 = 2.0;
    /// Above this much loss to the probe's own target, the path-MTU probe is
    /// meaningless: it reads a timeout as "too big", and on a path dropping
    /// packets of *every* size that conclusion is loss, not MTU.
    pub const PMTU_LOSS_GATE_PCT: f64 = 20.0;
    /// Own traffic (bytes/s, both directions) above which this machine is
    /// "busy" — moving enough (2 Mb/s: an ISO download, a backup) to be part
    /// of a congestion story on a modest link, whatever the nominal capacity.
    pub const OWN_BUSY_BPS: f64 = 250_000.0;
    /// A finding raises when present in ≥ RAISE_HITS of the last RAISE_WINDOW
    /// ticks, and clears after CLEAR_TICKS consecutive quiet ticks.
    pub const RAISE_HITS: usize = 4;
    pub const RAISE_WINDOW: usize = 6;
    pub const CLEAR_TICKS: u32 = 8;
    /// After a finding clears, its clear is held back this long: if it raises
    /// again within the window it is the same episode continuing (intermittent
    /// loss), not a fresh raise — one timeline entry each way instead of a
    /// ▲/✓ pair every half minute. The footer stops showing it at once.
    /// 45 s: long enough to fold the typical Wi-Fi loss burst cadence into
    /// one episode, short enough that a fix you just made is confirmed in
    /// the timeline while you are still watching for it.
    pub const FLAP_GRACE_SECS: u64 = 45;
    /// No verdict at all until this much uptime — early probes are still queued.
    pub const WARMUP_SECS: u64 = 10;
    /// A Degraded finding standing continuously this long stops being an
    /// episode and becomes the location's weather: a hotel network dropping
    /// 30% of ICMP *all day* is what normal looks like there, and blocking
    /// the baseline on it forever means the location can never establish —
    /// which is exactly what the learned loss normals exist to grade against.
    pub const WEATHER_SECS: u64 = 600;
    /// The recurrent form: finished episodes of one cause filling
    /// WEATHER_SECS of the last this-many seconds is the same weather,
    /// flapping or not.
    pub const WEATHER_WINDOW_SECS: i64 = 2 * WEATHER_SECS as i64;
}
use thresholds as th;

/// What is at fault. Declaration order is most-specific-first and doubles as
/// the ranking tiebreak; the caveat-class causes at the end are co-reported but
/// never the sole confident answer.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub enum Cause {
    /// The bottom rung: no default route, no address, or no gateway. Nothing
    /// measured beyond it means anything, so it ranks above everything.
    NoLink,
    /// Nothing else matters until the sign-in page is dealt with.
    CaptivePortal,
    /// ICMP paints an outage while the web demonstrably works: the summary
    /// state of a plane/hotel-grade network. Note-class — it replaces the
    /// ping-driven alarms it demoted, and ranks above other notes so the
    /// footer names the connection's real state rather than a busy CPU.
    UsableDegraded,
    GatewayLan,
    WifiLink,
    /// Frames corrupted on a cable: bad lead, bad port, duplex mismatch.
    WiredLink,
    Dns,
    /// The network's own resolver is down while public ones answer: internet
    /// names resolve, the NAS and the printer do not.
    LocalDns,
    /// A resolver answers names that don't exist — redirection, not resolution.
    DnsHijack,
    IspHop,
    WideInternet,
    Ipv6Broken,
    /// Full-size packets vanish and nothing says why: a path-MTU black hole.
    PathMtu,
    /// The web is dark — no handshake on 443, the web check failing — while
    /// something else provably crosses the internet: a reference resolver
    /// over UDP 53, or the egress monitor getting SSH, NTP or DNS out. A
    /// filter, not an outage, named port by port.
    WebFiltered,
    HttpBlocked,
    WebTarget,
    SingleDestination,
    Bufferbloat,
    /// The system clock disagrees with the world: HTTPS breaks while every
    /// network measurement is fine.
    ClockSkew,
    Machine,
    VpnCaveat,
}

impl Cause {
    /// Caveat-class findings colour the reading of everything else but must
    /// never outrank a network cause.
    pub fn is_caveat(self) -> bool {
        matches!(self, Cause::Machine | Cause::VpnCaveat)
    }

    /// Stable slug for the JSON report.
    pub fn label(self) -> &'static str {
        match self {
            Cause::NoLink => "no-link",
            Cause::CaptivePortal => "captive-portal",
            Cause::UsableDegraded => "degraded-usable",
            Cause::GatewayLan => "gateway",
            Cause::WifiLink => "link",
            Cause::WiredLink => "wired-link",
            Cause::Dns => "dns",
            Cause::LocalDns => "local-dns",
            Cause::DnsHijack => "dns-hijack",
            Cause::IspHop => "isp",
            Cause::WideInternet => "internet",
            Cause::Ipv6Broken => "ipv6",
            Cause::PathMtu => "path-mtu",
            Cause::WebFiltered => "web-filtered",
            Cause::HttpBlocked => "http-blocked",
            Cause::WebTarget => "web-target",
            Cause::SingleDestination => "destination",
            Cause::Bufferbloat => "bufferbloat",
            Cause::ClockSkew => "clock",
            Cause::Machine => "machine",
            Cause::VpnCaveat => "vpn-caveat",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Severity {
    Info,
    Degraded,
    Down,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Degraded => "degraded",
            Severity::Down => "down",
        }
    }
}

/// "3m 12s" — durations in event messages ("ended after …").
pub fn fmt_duration(d: Duration) -> String {
    let secs = d.as_secs();
    match (secs / 3600, (secs % 3600) / 60, secs % 60) {
        (0, 0, s) => format!("{s}s"),
        (0, m, s) => format!("{m}m {s:02}s"),
        (h, m, _) => format!("{h}h {m:02}m"),
    }
}

/// Ordinal wording, deliberately not fake percentages.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Confidence {
    Weak,
    Likely,
    Strong,
}

impl Confidence {
    pub fn word(self) -> &'static str {
        match self {
            Confidence::Weak => "weak",
            Confidence::Likely => "likely",
            Confidence::Strong => "strong",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Finding {
    pub cause: Cause,
    pub severity: Severity,
    pub confidence: Confidence,
    /// One line: "gateway unresponsive (100% loss)".
    pub summary: String,
    /// Supporting data lines for the triage overlay / doctor output.
    pub evidence: Vec<String>,
    /// Stable key detail (e.g. a target label) — hysteresis identity is
    /// `(cause, subject)`, so two bad destinations track independently.
    pub subject: String,
    /// True when this finding is explained by one further up the ladder (DNS
    /// failing because the gateway is dead). Still reported — nothing is
    /// suppressed — but ranked below the cause it is a symptom of, whatever
    /// its severity, so the headline names the cause and not the first thing
    /// that broke.
    pub symptom: bool,
    /// When the finding first raised, once it has passed hysteresis. `None`
    /// on the raw instantaneous evaluation.
    pub since: Option<Instant>,
}

impl Finding {
    /// A standing property of the network or its configuration — a tunnel in
    /// the path, a gateway that drops ICMP as policy — rather than an episode
    /// with an onset. The finding stays; the UI drops the "for 3m 12s" tag,
    /// which on an always-on VPN would just count octomon's uptime.
    pub fn steady(&self) -> bool {
        // GatewayLan at Info severity is exactly the drops-ICMP-but-forwards
        // note; every real gateway problem raises at Degraded or Down.
        self.cause == Cause::VpnCaveat
            || (self.cause == Cause::GatewayLan && self.severity == Severity::Info)
    }
}

/// One hop of the path as the analysis sees it, whichever is measuring it:
/// the path monitor when one is running, else the hop rows that startup
/// discovery put in the Connection Quality table and has probed every second
/// since. The ISP-path rung and finding read this one shape, so starting a
/// monitor refines the answer rather than being the only way to get one.
struct PathHop {
    ttl: u8,
    addr: Option<std::net::IpAddr>,
    /// Outcomes in the window: the finding wants more of them than the rung.
    samples: usize,
    /// Recent loss, once `th::MIN_SAMPLES` have been seen.
    loss: Option<f64>,
    /// A stand-in for the far end of the path rather than a hop on it: the
    /// built-in targets, under discovery. They say whether traffic gets past
    /// the early hops; they are not candidates for "loss begins here".
    beyond: bool,
    /// Which path this hop is on. The v4 and v6 paths share nothing past the
    /// gateway, so a silent v6 hop says nothing about v4 forwarding and a
    /// lossy one is a v6 problem, named as such.
    v6: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PathSource {
    Monitor,
    Discovery,
    /// No monitor, and discovery found no answering hop past the gateway.
    None,
}

fn path_hops(s: &AppState) -> (Vec<PathHop>, PathSource) {
    if let Some(m) = &s.hop_monitor {
        let hops = m
            .hops
            .iter()
            .map(|h| {
                let st = h.stat.as_ref();
                PathHop {
                    ttl: h.ttl,
                    addr: h.addr,
                    samples: st.map_or(0, |st| st.window.len()),
                    loss: st
                        .filter(|st| st.window.len() >= th::MIN_SAMPLES)
                        .map(|st| st.recent_loss_pct(th::RECENT)),
                    beyond: false,
                    v6: m.dest.is_ipv6(),
                }
            })
            .collect();
        return (hops, PathSource::Monitor);
    }
    let measured =
        |t: &TargetStat| (t.window.len() >= th::MIN_SAMPLES).then(|| t.recent_loss_pct(th::RECENT));
    let mut hops: Vec<PathHop> = s
        .targets
        .iter()
        .filter_map(|t| {
            let ttl = t.hop_ttl().filter(|ttl| *ttl >= 2)?;
            Some(PathHop {
                ttl,
                addr: Some(t.addr),
                samples: t.window.len(),
                loss: measured(t),
                beyond: false,
                v6: t.addr.is_ipv6(),
            })
        })
        .collect();
    let source = if hops.is_empty() {
        PathSource::None
    } else {
        PathSource::Discovery
    };
    // The far end of each family's path: the v4 built-in targets, and their
    // auto-added v6 twins.
    hops.extend(
        s.targets
            .iter()
            .filter(|t| {
                (!t.discovered && !s.is_lan_addr(t.addr) && t.addr.is_ipv4()) || t.is_v6_anchor()
            })
            .map(|t| PathHop {
                ttl: u8::MAX,
                addr: Some(t.addr),
                samples: t.window.len(),
                loss: measured(t),
                beyond: true,
                v6: t.addr.is_ipv6(),
            }),
    );
    hops.sort_by_key(|h| h.ttl);
    (hops, source)
}

/// One family's early path (hops 2 to 4), graded.
struct FamilyPath {
    /// Recent loss of each early hop that is measured and not silent.
    early: Vec<f64>,
    /// Early hops answering nothing while something beyond them answers.
    silent: usize,
    /// Something past the gateway answers at all.
    forwards: bool,
    /// The furthest early hop with an opinion, for "hops 2-N".
    last_ttl: u8,
}

/// `None` when the family has no hops on the path at all.
fn grade_path(hops: &[PathHop], v6: bool) -> Option<FamilyPath> {
    let fam: Vec<&PathHop> = hops.iter().filter(|h| h.v6 == v6).collect();
    if !fam.iter().any(|h| !h.beyond) {
        return None;
    }
    let healthy = |h: &PathHop| h.loss.is_some_and(|l| l < th::LOSS_BAD_PCT);
    let answers_beyond = |ttl: u8| fam.iter().any(|o| o.ttl > ttl && healthy(o));
    let mut silent = 0usize;
    let mut last_ttl = 2u8;
    let early: Vec<f64> = fam
        .iter()
        .filter(|h| !h.beyond && h.ttl >= 2 && h.ttl <= 4)
        .filter_map(|h| {
            let loss = h.loss?;
            last_ttl = last_ttl.max(h.ttl);
            if loss >= 100.0 && answers_beyond(h.ttl) {
                silent += 1;
                return None;
            }
            Some(loss)
        })
        .collect();
    Some(FamilyPath {
        early,
        silent,
        forwards: fam.iter().any(|o| o.ttl > 1 && healthy(o)),
        last_ttl,
    })
}

impl FamilyPath {
    fn worst(&self) -> f64 {
        self.early.iter().copied().fold(0.0_f64, f64::max)
    }

    fn status(&self) -> RungStatus {
        if self.early.is_empty() {
            if self.silent > 0 || self.forwards {
                RungStatus::Ok
            } else {
                RungStatus::Unknown
            }
        } else if self.worst() >= th::LOSS_BAD_PCT {
            RungStatus::Bad
        } else if self.worst() >= th::LOSS_WARN_PCT {
            RungStatus::Warn
        } else {
            RungStatus::Ok
        }
    }

    /// The rung's own words for this family.
    fn detail(&self) -> String {
        if self.early.is_empty() && self.silent == 0 {
            // Something is measuring; the early hops just never answered
            // the walk — routine behind carrier-grade or hypervisor NAT.
            if self.forwards {
                "early hops never answer (ICMP-silent) · path forwards".to_string()
            } else {
                "watching the path — no hops answering yet".to_string()
            }
        } else if self.early.is_empty() {
            format!(
                "{} hop{} silent (ICMP policy) · path forwards",
                self.silent,
                if self.silent == 1 { "" } else { "s" }
            )
        } else {
            format!(
                "hops 2-{} · worst loss {:.0}%{}",
                self.last_ttl,
                self.worst(),
                if self.silent > 0 {
                    format!(" · {} silent", self.silent)
                } else {
                    String::new()
                }
            )
        }
    }

    /// The same, as a clause after the other family's detail.
    fn clause(&self, name: &str) -> String {
        if self.early.is_empty() && self.silent == 0 {
            if self.forwards {
                format!(" · {name} early hops silent, path forwards")
            } else {
                format!(" · {name} hops not answering yet")
            }
        } else if self.early.is_empty() {
            format!(" · {name} {} silent, path forwards", self.silent)
        } else {
            format!(
                " · {name} worst loss {:.0}%{}",
                self.worst(),
                if self.silent > 0 {
                    format!(", {} silent", self.silent)
                } else {
                    String::new()
                }
            )
        }
    }
}

/// Bad over Warn over Ok; an unknown second family never greys a rung the
/// first family has graded.
fn worse(a: RungStatus, b: RungStatus) -> RungStatus {
    let rank = |r: RungStatus| match r {
        RungStatus::Bad => 3,
        RungStatus::Warn => 2,
        RungStatus::Ok => 1,
        RungStatus::Unknown => 0,
    };
    if rank(b) > rank(a) { b } else { a }
}

/// The rank order: causes before their symptoms, then severity, then
/// confidence, then specificity — except caveat-class causes always sort after
/// network causes. Symptoms sorting last is what makes this a ladder: a dead
/// gateway with DNS timing out behind it headlines the gateway, however loud
/// the DNS failure is.
fn rank(findings: &mut [Finding]) {
    findings.sort_by(|a, b| {
        (
            a.cause.is_caveat(),
            a.symptom,
            b.severity,
            b.confidence,
            a.cause,
            &a.subject,
        )
            .cmp(&(
                b.cause.is_caveat(),
                b.symptom,
                a.severity,
                a.confidence,
                b.cause,
                &b.subject,
            ))
    });
}

/// The headline state the footer renders.
#[derive(Clone, Debug)]
pub enum Verdict {
    /// Not enough data to say anything — never rendered as "healthy".
    Insufficient(String),
    Healthy,
    /// ALL active findings, ranked — never collapsed to one.
    Problems(Vec<Finding>),
}

impl Default for Verdict {
    fn default() -> Self {
        Verdict::Insufficient("measuring…".to_string())
    }
}

/// A subsystem on the triage ladder, in blame order from the machine outward.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Area {
    Machine,
    Link,
    Gateway,
    Dns,
    IspPath,
    Internet,
    /// HTTP-layer reachability — the internet as a browser sees it.
    Http,
    Destinations,
}

impl Area {
    pub fn label(self) -> &'static str {
        match self {
            Area::Machine => "machine",
            Area::Link => "link",
            Area::Gateway => "gateway",
            Area::Dns => "DNS",
            Area::IspPath => "ISP path",
            Area::Internet => "internet",
            Area::Http => "web (HTTP)",
            Area::Destinations => "destinations",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RungStatus {
    Ok,
    Warn,
    Bad,
    /// No data — distinct from Ok, because "not measured" must never read as
    /// "measured and fine".
    Unknown,
}

impl RungStatus {
    pub fn label(self) -> &'static str {
        match self {
            RungStatus::Ok => "ok",
            RungStatus::Warn => "warn",
            RungStatus::Bad => "bad",
            RungStatus::Unknown => "unknown",
        }
    }
}

/// One rung of the ladder: a subsystem, its status, and the data behind it —
/// healthy rungs carry their exonerating evidence.
#[derive(Clone, Debug)]
pub struct Rung {
    pub area: Area,
    pub status: RungStatus,
    pub detail: String,
}

/// Grade ladder for [`Performance`], worst last so `max` names the component
/// that drags the connection down.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum PerfGrade {
    Excellent,
    Good,
    Fair,
    Poor,
}

impl PerfGrade {
    pub fn label(self) -> &'static str {
        match self {
            PerfGrade::Excellent => "excellent",
            PerfGrade::Good => "good",
            PerfGrade::Fair => "fair",
            PerfGrade::Poor => "poor",
        }
    }
}

/// The absolute performance read: what the connection measures on a universal
/// scale, deliberately blind to the location's learned normal. The rungs and
/// findings answer "is anything wrong *for here*?"; this answers what "nothing
/// wrong here" is worth — on hotel Wi-Fi every rung can be green while the
/// level of service is poor.
#[derive(Clone, Debug)]
pub struct Performance {
    /// The worst component's grade: one bad dimension is what a call or a
    /// page load actually feels.
    pub grade: PerfGrade,
    /// The component readings ("latency 148ms · jitter 84ms (poor) · …"),
    /// each annotated with its own grade from fair down.
    pub detail: String,
}

/// The full picture: every rung, always in ladder order, plus ranked findings.
#[derive(Clone, Default, Debug)]
pub struct Triage {
    pub rungs: Vec<Rung>,
    /// The one-shot / background checks (clock, proxy, MTU, NAT, DNS honesty…).
    pub checks: Vec<Check>,
    /// Instantaneous (no hysteresis) — what the rules say *right now*. The
    /// footer shows the hysteresis-filtered set from [`VerdictState`] instead.
    pub findings: Vec<Finding>,
    /// Absolute level of service, independent of the baseline-relative rungs.
    /// `None` until the anchors have data.
    pub performance: Option<Performance>,
}

/// How healthy one probed target looks right now.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Health {
    NoData,
    Good,
    Warn,
    Bad,
}

/// `normal_loss` is the learned loss for this kind of path on this network,
/// when there is one — a plane's 30% is its weather, an office's 30% is an
/// incident, and this is where the two stop being judged by the same number.
fn probe_health(t: &TargetStat, normal_loss: Option<f64>, normal_ms: Option<f64>) -> Health {
    if t.window.len() < th::MIN_SAMPLES {
        return Health::NoData;
    }
    let loss = t.recent_loss_pct(th::RECENT);
    let lost = t
        .window
        .iter()
        .rev()
        .take(th::RECENT)
        .filter(|ok| !**ok)
        .count();
    match loss_grade(loss, normal_loss) {
        RttGrade::Bad if lost >= th::LOSS_MIN_LOST => return Health::Bad,
        RttGrade::Bad | RttGrade::Warn => return Health::Warn,
        RttGrade::Good => {}
    }
    if inflated_vs(t, normal_ms) {
        return Health::Warn;
    }
    Health::Good
}

/// [`inflated`], with the location's learned normal as a second floor. A
/// session that began while the path was already slow has a session floor
/// that *is* the slow state, so against it nothing is ever inflated; the
/// normal is the one thing that still knows ("~0 ms normal here" beside a
/// 272 ms gateway). The caller passes a normal only from an established
/// baseline, so first visits are judged on the session alone as before.
fn inflated_vs(t: &TargetStat, normal_ms: Option<f64>) -> bool {
    inflated(t)
        || normal_ms
            .zip(t.stats(th::RECENT).mean)
            .is_some_and(|(normal, mean)| crate::baseline::well_above(mean, normal))
}

/// The web check failed before it could connect: its hostname never
/// resolved. The check goes through the system resolver like a browser does,
/// so this is DNS seen from the application side, not a web fault.
fn web_lookup_failed(s: &AppState) -> bool {
    matches!(&s.http.v4, crate::app::FamilyProbe::Fail(r) if r == crate::collectors::http::LOOKUP_FAILED)
}

/// What an inflation summary compares against: the session floor when that
/// is what showed it, else the learned normal that did.
fn inflation_reference(t: &TargetStat, normal_ms: Option<f64>) -> String {
    match normal_ms {
        Some(normal) if !inflated(t) => format!("~{normal:.0}ms normal here"),
        _ => format!("{} floor", fmt_ms(t.floor_ms())),
    }
}

/// How one round-trip reading compares with what this path normally shows.
/// The question the colour answers is "is this worse than it should be
/// *here*", not "is this far away": 160 ms through a VPN exit on another
/// continent is physics, and a 5 ms LAN gateway sitting at 40 ms is a fault.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RttGrade {
    Good,
    Warn,
    Bad,
}

/// Grade `ms` against `reference_ms`, the path's idle floor (its session
/// minimum, lowered to the learned normal for this network when there is
/// one). Relative bands — within 1.5× is fine, up to 3× is a caution, beyond
/// is bad — with the old absolute thresholds kept as floors, so a LAN path
/// with a 2 ms floor still reads yellow at 50 ms and red at 150 ms rather than
/// at 3 ms and 6 ms. With no reference at all, the absolute scale stands.
pub fn rtt_grade(ms: f64, reference_ms: Option<f64>) -> RttGrade {
    let r = reference_ms.unwrap_or(0.0).max(0.0);
    let good_max = (r * 1.5).max(th::RTT_WARN_MS);
    let bad_min = (r * th::RTT_INFLATED_FACTOR).max(th::RTT_BAD_MS);
    if ms <= good_max {
        RttGrade::Good
    } else if ms <= bad_min {
        RttGrade::Warn
    } else {
        RttGrade::Bad
    }
}

/// The reference floor for a target: its usual best this session (see
/// [`TargetStat::floor_ms`]), lowered to this network's learned normal for
/// that kind of target when a baseline is established — so a session that
/// *starts* degraded still has something honest to be judged against. The one
/// reference every latency judgement shares — table colours, rung statuses
/// and findings — so the surfaces move together instead of grading the same
/// signal against three different bars.
pub fn rtt_reference(t: &TargetStat, s: &AppState) -> Option<f64> {
    let learned = s
        .baseline
        .as_ref()
        .filter(|b| b.established())
        .and_then(|b| {
            if t.hop_ttl() == Some(1) {
                b.gateway_ms
            } else if !t.discovered {
                b.anchor_ms
            } else {
                None
            }
        });
    match (t.floor_ms(), learned) {
        (Some(m), Some(l)) => Some(m.min(l)),
        (Some(m), None) => Some(m),
        (None, l) => l,
    }
}

/// Grade `loss` against `normal`, this network's learned loss for the same
/// kind of path. Relative bands with the absolute thresholds kept as floors,
/// exactly like [`rtt_grade`]: with no learned normal (or a clean one) the
/// absolute scale stands unchanged, so first visits and healthy networks are
/// judged as before.
pub fn loss_grade(loss: f64, normal: Option<f64>) -> RttGrade {
    let n = normal.unwrap_or(0.0).max(0.0);
    let good_max = (n * th::LOSS_NORMAL_WARN_FACTOR).max(th::LOSS_WARN_PCT);
    let bad_min = (n * th::LOSS_NORMAL_BAD_FACTOR).max(th::LOSS_BAD_PCT);
    if loss >= bad_min {
        RttGrade::Bad
    } else if loss >= good_max {
        RttGrade::Warn
    } else {
        RttGrade::Good
    }
}

/// The learned-normal loss to grade this target against: the gateway's for
/// the gateway, the anchors' for an endpoint target, nothing for a mid-path
/// hop (routers deprioritise ICMP as policy; their loss has no "normal").
pub fn loss_reference(t: &TargetStat, s: &AppState) -> Option<f64> {
    let b = s.baseline.as_ref().filter(|b| b.established())?;
    if t.hop_ttl() == Some(1) {
        b.gateway_loss_pct
    } else if !t.discovered {
        b.anchor_loss_pct
    } else {
        None
    }
}

/// Recent mean RTT well above the path's usual floor.
fn inflated(t: &TargetStat) -> bool {
    match (t.stats(th::RECENT).mean, t.floor_ms()) {
        (Some(mean), Some(min)) => {
            mean > (min * th::RTT_INFLATED_FACTOR).max(th::RTT_INFLATED_FLOOR_MS)
        }
        _ => false,
    }
}

/// How much of the congestion story this machine's own traffic could be.
enum OwnLoad {
    /// Nothing meaningful moving: congestion, if any, is someone else's.
    Quiet,
    /// Real traffic (an ISO download, a backup) but not provably saturating —
    /// on a shared hotel link the true capacity is unknown and often *is*
    /// whatever the download is getting, so the claim stays hedged.
    Busy(String),
    /// Above half the WAN capacity a speed test learned here (or 30% of the
    /// negotiated link speed): saturation, claimable outright.
    Loaded(String),
}

/// Judge this machine's own traffic, naming the top talker so a finding can
/// say *whose* load it is. The capacity comparison uses what actually
/// saturates — the learned WAN speed, else the negotiated link speed (a poor
/// bound: a 130 Mb/s radio into a 10 Mb/s hotel uplink never looks loaded by
/// it, which is why Busy exists as a band below Loaded).
fn own_load(s: &AppState) -> OwnLoad {
    let total = s.throughput.down_bps + s.throughput.up_bps;
    if total < th::OWN_BUSY_BPS {
        return OwnLoad::Quiet;
    }
    let top = s
        .processes
        .iter()
        .max_by(|a, b| (a.down_bps + a.up_bps).total_cmp(&(b.down_bps + b.up_bps)))
        .filter(|p| p.down_bps + p.up_bps > 50_000.0 && !p.name.is_empty());
    let desc = format!(
        "↓{:.1} ↑{:.1} Mb/s{}",
        s.throughput.down_bps * 8.0 / 1e6,
        s.throughput.up_bps * 8.0 / 1e6,
        top.map(|p| format!(" — mostly {}", p.name))
            .unwrap_or_default()
    );
    // WAN capacity, best source first: the baseline's (folded from clean-time
    // tests), else the newest recorded speed test at this location — the [s]
    // the user just ran is exactly what this link had to give, whatever the
    // baseline was allowed to keep.
    let baseline = s.baseline.as_ref().filter(|b| b.established());
    let network = s
        .baseline
        .as_ref()
        .map(|b| b.display_name().to_string())
        .or_else(|| crate::baseline::fingerprint(&s.netinfo).map(|(_, l)| l));
    let recent = network.as_deref().and_then(|n| {
        s.speed_history
            .iter()
            .rev()
            .find(|r| r.network.as_deref() == Some(n))
    });
    let down_cap = baseline
        .and_then(|b| b.down_mbps)
        .or(recent.map(|r| r.down_mbps))
        .map(|m| m * 1e6);
    let up_cap = baseline
        .and_then(|b| b.up_mbps)
        .or(recent.map(|r| r.up_mbps))
        .map(|m| m * 1e6);
    let wan_loaded = down_cap.is_some_and(|c| s.throughput.down_bps * 8.0 > 0.5 * c)
        || up_cap.is_some_and(|c| s.throughput.up_bps * 8.0 > 0.5 * c);
    let link_loaded = s
        .netinfo
        .link_speed_bps
        .is_some_and(|cap| total * 8.0 > 0.3 * cap as f64);
    if wan_loaded || link_loaded {
        OwnLoad::Loaded(desc)
    } else {
        OwnLoad::Busy(desc)
    }
}

fn fmt_ms(v: Option<f64>) -> String {
    v.map(|x| format!("{x:.0}ms")).unwrap_or_else(|| "—".into())
}

/// The auto-discovered gateway target, matched by address first (labels are
/// only a convention), falling back to the discovery label. The fallback
/// matters on a VPN, where the routing table's gateway (the tunnel's own
/// address) is not the address discovery actually pings.
pub(crate) fn gateway_target(s: &AppState) -> Option<&TargetStat> {
    s.targets
        .iter()
        .find(|t| t.discovered && t.addr.to_string() == s.netinfo.gateway_ip)
        .or_else(|| {
            s.targets
                .iter()
                .find(|t| t.discovered && t.label == "gateway")
        })
}

/// Why no verdict can be given yet, or `None` once there is enough to judge.
pub fn insufficient_reason(s: &AppState) -> Option<String> {
    if s.icmp_error.is_some() {
        // A working HTTP probe still proves connectivity the way a browser
        // experiences it, so ICMP being blocked no longer blinds the verdict.
        let http_alive = matches!(s.http.v4, crate::app::FamilyProbe::Ok(_))
            || matches!(s.http.v6, crate::app::FamilyProbe::Ok(_))
            || matches!(s.http.v4, crate::app::FamilyProbe::Captive(_))
            || matches!(s.http.v6, crate::app::FamilyProbe::Captive(_));
        return if http_alive {
            None
        } else {
            Some("ICMP unavailable — cannot measure".to_string())
        };
    }
    let warmed = s.started.elapsed().as_secs() >= th::WARMUP_SECS;
    let sampled = s.targets.iter().any(|t| t.window.len() >= th::MIN_SAMPLES);
    if !warmed || !sampled {
        return Some("measuring…".to_string());
    }
    None
}

/// Whether this network blackholes ICMP wholesale: every anchor with enough
/// samples is at (essentially) total loss while an HTTP probe succeeds — the
/// signature of a VM host or hotel network dropping ICMP as policy, not of an
/// outage. Azure does this to every VM.
pub fn icmp_blackholed(s: &AppState) -> bool {
    let http_ok = matches!(s.http.v4, crate::app::FamilyProbe::Ok(_))
        || matches!(s.http.v6, crate::app::FamilyProbe::Ok(_));
    if !http_ok {
        return false;
    }
    let mut sampled = 0;
    for t in s.targets.iter().filter(|t| !t.discovered) {
        if t.window.len() < th::MIN_SAMPLES {
            continue;
        }
        sampled += 1;
        if t.recent_loss_pct(th::RECENT) < 99.5 {
            return false;
        }
    }
    sampled > 0
}

/// HTTPS has gone dark on a link that is up: the TCP :443 series to every
/// sampled anchor is lost. What pings do is beside the point, and so is the
/// connectivity check, which is plain HTTP on port 80 — a filter that blocks
/// 443 blocks the web people actually use whether or not it also drops ICMP
/// or lets port 80 through (found in the field: a 443-only rule left every
/// rung green). A captive portal is its own story and does not count. This
/// starts the egress monitor, and is what the "filtered, not down" reading
/// rests on.
pub fn https_dark(s: &AppState) -> bool {
    use crate::app::FamilyProbe as FP;
    if link_state(s) != LinkState::Up {
        return false;
    }
    if matches!(s.http.v4, FP::Captive(_)) || matches!(s.http.v6, FP::Captive(_)) {
        return false;
    }
    let mut sampled = 0;
    for t in s
        .targets
        .iter()
        .filter(|t| !t.discovered && !s.is_lan_addr(t.addr))
    {
        if t.tcp.window.len() < th::MIN_SAMPLES {
            continue;
        }
        sampled += 1;
        if t.tcp.recent_loss_pct(th::RECENT) < th::LOSS_DOWN_PCT {
            return false;
        }
    }
    sampled > 0
}

/// The whole web dark: HTTPS dark *and* the plain-HTTP connectivity check
/// failing too — the state that reads as a dead internet.
pub fn web_dark(s: &AppState) -> bool {
    use crate::app::FamilyProbe as FP;
    https_dark(s) && matches!(s.http.v4, FP::Fail(_)) && !matches!(s.http.v6, FP::Ok(_))
}

/// Which probe family the quality table shows unless the user picked one:
/// ICMP, or TCP where the network blackholes ICMP, or the egress monitor's
/// rows while it is running — the numbers that still mean something.
pub fn auto_family(s: &AppState) -> crate::app::ProbeFamily {
    use crate::app::ProbeFamily as F;
    // Every sampled anchor lost over ICMP, whatever the web check says.
    let icmp_dead = {
        let sampled: Vec<&TargetStat> = s
            .targets
            .iter()
            .filter(|t| !t.discovered && t.window.len() >= th::MIN_SAMPLES)
            .collect();
        !sampled.is_empty()
            && sampled
                .iter()
                .all(|t| t.recent_loss_pct(th::RECENT) >= 99.5)
    };
    let monitor_up = s.egress_monitor.as_ref().is_some_and(|m| m.active);
    // The egress rows are the default only while nothing else measures:
    // with pings answering, the ICMP numbers are the path's and the table
    // opens on them, the egress rows a keypress away (found in the field:
    // ICMP restored with 443 still blocked left the table on the monitor).
    if monitor_up && icmp_dead {
        F::Egress
    } else if icmp_blackholed(s) && !https_dark(s) {
        F::Tcp
    } else {
        F::Icmp
    }
}

/// The bottom rung, before any probe is consulted: is there a link with an
/// address and a way out at all? Every failure further up is a symptom of this.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LinkState {
    /// No default route — Wi-Fi off, cable out, or nothing configured yet.
    NoRoute,
    /// An interface, but only a self-assigned 169.254.x address — DHCP gave
    /// nothing. The classic "connected, no internet".
    SelfAssigned,
    /// An interface with an address but no gateway to hand packets to.
    NoGateway,
    Up,
}

pub fn link_state(s: &AppState) -> LinkState {
    let n = &s.netinfo;
    // Cold start on a machine with no network: netinfo never populates. Give
    // it the warm-up period before calling that a fault rather than "not yet".
    let warmed = s.started.elapsed().as_secs() >= th::WARMUP_SECS;
    if s.link_lost || (n.iface.is_empty() && warmed) {
        return LinkState::NoRoute;
    }
    if n.iface.is_empty() {
        return LinkState::Up; // not known yet; the rung reads Unknown from the data
    }
    let v4_self_assigned = !n.ipv4.is_empty()
        && n.ipv4.iter().all(|a| {
            a.split('/')
                .next()
                .and_then(|ip| ip.parse::<std::net::Ipv4Addr>().ok())
                .is_some_and(|ip| ip.is_link_local())
        });
    // One rulebook with the HTTP prober: fe80/ULA/site-local don't count.
    let has_global_v6 = crate::collectors::http::has_global_v6(&n.ipv6);
    if v4_self_assigned && !has_global_v6 {
        return LinkState::SelfAssigned;
    }
    let no_gateway = n.gateway_ip.is_empty() || n.gateway_ip == "-";
    if no_gateway && n.tunnel.is_none() {
        return LinkState::NoGateway;
    }
    LinkState::Up
}

/// Why the path-MTU reading cannot be trusted right now, when it can't be.
/// The DF probe distinguishes packet sizes by which ones get answers; while
/// the path drops a large share of packets of *every* size, a timeout says
/// nothing about size, and a black-hole conclusion drawn from timeouts is
/// noise. Judged on the ping loss to the probe's own target when that address
/// is being pinged, else on the best-behaved anchor (if even the cleanest
/// path is above the gate, everything is).
pub fn pmtu_gated_for(s: &AppState, p: &crate::app::PmtuResult) -> Option<String> {
    if !p.blackhole {
        return None;
    }
    let loss = s
        .targets
        .iter()
        .find(|t| t.addr == p.target && t.window.len() >= th::MIN_SAMPLES)
        .map(|t| t.recent_loss_pct(th::RECENT))
        .or_else(|| {
            s.targets
                .iter()
                .filter(|t| !t.discovered && t.window.len() >= th::MIN_SAMPLES)
                .map(|t| t.recent_loss_pct(th::RECENT))
                .min_by(f64::total_cmp)
        })?;
    (loss >= th::PMTU_LOSS_GATE_PCT).then(|| {
        format!("path drops {loss:.0}% of even small packets — can't judge sizes until that clears")
    })
}

/// One definition of confidence, so the word means the same in every rule:
/// `contradicted` (evidence against, or the finding is a symptom of something
/// upstream) → Weak; `contrast` (the discriminating comparison holds — ping
/// works but names don't, gateway fine but anchors fail) with an independent
/// `corroboration` (baseline, a second probe family, downstream persistence)
/// → Strong; contrast alone → Likely.
fn judge(contrast: bool, corroborated: bool, contradicted: bool) -> Confidence {
    if contradicted {
        Confidence::Weak
    } else if contrast && corroborated {
        Confidence::Strong
    } else {
        Confidence::Likely
    }
}

/// Pure, instantaneous read of the whole state. No hysteresis, no I/O — doctor
/// mode calls it once after a batch observation; the live task calls it every
/// tick and filters through [`VerdictState`].
pub fn evaluate(s: &AppState) -> Triage {
    let link = link_state(s);
    let gw = gateway_target(s);
    // A baseline with enough healthy minutes behind it turns absolute numbers
    // into "vs your normal here" — evidence and confidence, never a gate:
    // absolute thresholds still work on the first visit to a network.
    let baseline = s.baseline.as_ref().filter(|b| b.established());
    // Learned loss normals scale the loss judgement itself (see loss_grade):
    // on a network whose permanent weather is lossy ICMP, only loss *worse
    // than usual here* is a fault.
    let gw_norm = baseline.and_then(|b| b.gateway_loss_pct);
    let anchor_norm = baseline.and_then(|b| b.anchor_loss_pct);
    // Learned latency normals are a second floor for the inflation
    // judgement (see inflated_vs): without them a session started during
    // the slow spell would never call it slow.
    let gw_norm_ms = baseline.and_then(|b| b.gateway_ms);
    let anchor_norm_ms = baseline.and_then(|b| b.anchor_ms);
    let gw_health = gw
        .map(|g| probe_health(g, gw_norm, gw_norm_ms))
        .unwrap_or(Health::NoData);
    // Anchors: the built-in resolvers (Cloudflare/Google/Quad9), the jury
    // that decides whether *the internet* is reachable. They are chosen
    // because they answer pings from anywhere, so their silence means
    // something. A target the user added is not on the jury: a game server,
    // a corporate box or a CDN edge that never answered ICMP in its life says
    // nothing about the internet, and three of them out-voted the anchors
    // into "internet unreachable" while the game played on. Those targets
    // are judged one at a time, against the jury's consensus, further down.
    // Only when no built-in is configured at all do the user's endpoints
    // stand in as the jury — better a rough vote than none.
    // Discovered mid-path hops are excluded from both — routers deprioritise
    // ICMP, and a lossy hop that forwards fine is not a destination problem.
    // A target on the LAN (a printer, the NAS) says nothing about the internet
    // and must not vote on it; it gets its own local finding below.
    let endpoints: Vec<&TargetStat> = s
        .targets
        .iter()
        .filter(|t| !t.discovered && !s.is_lan_addr(t.addr))
        .collect();
    let has_builtin = endpoints
        .iter()
        .any(|t| crate::config::is_builtin_anchor(t.addr));
    let (anchors, own): (Vec<&TargetStat>, Vec<&TargetStat>) = endpoints
        .iter()
        .copied()
        .partition(|t| !has_builtin || crate::config::is_builtin_anchor(t.addr));
    let lan_targets: Vec<&TargetStat> = s
        .targets
        .iter()
        .filter(|t| !t.discovered && s.is_lan_addr(t.addr))
        .collect();
    let with_data: Vec<&TargetStat> = anchors
        .iter()
        .copied()
        .filter(|t| probe_health(t, anchor_norm, anchor_norm_ms) != Health::NoData)
        .collect();
    let bad: Vec<&TargetStat> = with_data
        .iter()
        .copied()
        .filter(|t| probe_health(t, anchor_norm, anchor_norm_ms) == Health::Bad)
        .collect();
    let fine = with_data.len() - bad.len();
    // The user's own targets, with data: never jurors, always destinations.
    let own: Vec<&TargetStat> = own
        .into_iter()
        .filter(|t| probe_health(t, anchor_norm, anchor_norm_ms) != Health::NoData)
        .collect();
    let own_bad: Vec<&TargetStat> = own
        .iter()
        .copied()
        .filter(|t| probe_health(t, anchor_norm, anchor_norm_ms) == Health::Bad)
        .collect();
    let gw_fine = matches!(gw_health, Health::Good | Health::Warn);
    // Every anchor packet transits the gateway, so ≥2 clean anchors with none
    // failing *prove* it forwards — an "unresponsive" gateway in that state is
    // dropping ICMP addressed to itself as policy (airport/hotel Wi-Fi does
    // this routinely), not failing. The rules below must not read it as dead:
    // it is not a cause, and nothing else is its symptom.
    let gw_drops_icmp = gw.is_some_and(|g| {
        g.recent_loss_pct(th::RECENT) >= th::LOSS_DOWN_PCT
            && gw_health == Health::Bad
            && fine >= 2
            && bad.is_empty()
    });

    // Self-inflicted load: the speed test saturates the link on purpose, so
    // while it runs — and until its samples have left the recent window the
    // findings below judge on — loss and latency are expected, and pinning
    // them on the network would be blaming it for what this program did.
    let speedtest_running = matches!(s.speedtest.status, crate::app::SpeedStatus::Running);
    let self_load = speedtest_running
        || s.speedtest.last_run.is_some_and(|t| {
            t.elapsed().as_secs_f64() * s.samples_per_sec.max(0.1) < th::RECENT as f64
        });

    let mut findings: Vec<Finding> = Vec::new();

    // --- link: is there anything to measure over? ---
    if link != LinkState::Up {
        let n = &s.netinfo;
        let (summary, evidence) = match link {
            LinkState::NoRoute => (
                match n.medium {
                    LinkMedium::WiFi => "not connected — Wi-Fi is off or not associated".to_string(),
                    m if m.is_wired() => "not connected — cable unplugged or link down".to_string(),
                    _ => "not connected — no default route".to_string(),
                },
                vec![if n.iface.is_empty() {
                    "no interface holds a default route".to_string()
                } else {
                    format!("{} lost its default route", n.iface)
                }],
            ),
            LinkState::SelfAssigned => (
                "no DHCP lease — self-assigned address, nothing beyond the machine is reachable"
                    .to_string(),
                vec![
                    format!("{}: {}", n.iface, n.ipv4.join(", ")),
                    "169.254.x.x is what the OS uses when no DHCP server answered — the router (or its DHCP) is the place to look".to_string(),
                ],
            ),
            LinkState::NoGateway => (
                format!("{} has an address but no gateway — nothing routes off the LAN", n.iface),
                vec![format!("{}: {} · gateway none", n.iface, n.ipv4.join(", "))],
            ),
            LinkState::Up => unreachable!(),
        };
        findings.push(Finding {
            cause: Cause::NoLink,
            severity: Severity::Down,
            confidence: Confidence::Strong,
            summary,
            evidence,
            subject: String::new(),
            symptom: false,
            since: None,
        });
    }
    let no_link = link != LinkState::Up;

    // --- gateway / LAN ---
    if let Some(g) = gw {
        let loss = g.recent_loss_pct(th::RECENT);
        // An established baseline gets a veto over the *inflation* claim: on a
        // network whose learned normal already sits near the current reading,
        // absolute thresholds are the wrong judge and would flap all day.
        // Loss-based raises are scaled the same way inside probe_health: loss
        // *does* have a normal per location (a plane's gateway drops packets
        // as policy), and only loss worse than usual here reaches Bad.
        let baseline_says_normal = baseline
            .and_then(|b| b.gateway_ms)
            .zip(g.stats(th::RECENT).mean)
            .is_some_and(|(normal, cur)| !crate::baseline::well_above(cur, normal));
        let raise = gw_health == Health::Bad
            || (gw_health != Health::NoData && inflated_vs(g, gw_norm_ms) && !baseline_says_normal);
        if raise {
            // An ICMP-dropping-but-forwarding gateway flips the claim from an
            // alarm to a note: the clean anchors stop being a contradiction of
            // "gateway down" and become the corroboration of "gateway drops
            // ICMP". A real gateway death takes the anchors with it within a
            // probe round, so that state never survives an actual outage.
            let severity = if gw_drops_icmp {
                Severity::Info
            } else if loss >= th::LOSS_DOWN_PCT {
                Severity::Down
            } else {
                Severity::Degraded
            };
            // Corroboration: everything behind a dead gateway fails, so bad
            // anchors make the story consistent. Fine anchors *contradict* it —
            // many gateways deprioritise ICMP while forwarding perfectly.
            let mut confidence = if gw_drops_icmp {
                judge(true, fine >= 3, false)
            } else {
                judge(true, bad.len() >= 2, fine >= 2 && bad.is_empty())
            };
            // Latency inflation is localised by consensus, the way loss is:
            // when the anchors are inflated *with* the gateway, every measured
            // path shares only the first hop, so the story is the access link
            // (the radio's airtime, the uplink's queue) — not the gateway box
            // failing, and not the wide internet. Only the gateway inflated is
            // the gateway's own claim.
            let inflated_anchors = with_data
                .iter()
                .filter(|t| inflated_vs(t, anchor_norm_ms))
                .count();
            let uniform = inflated_vs(g, gw_norm_ms)
                && with_data.len() >= 2
                && inflated_anchors * 2 >= with_data.len();
            let summary = if gw_drops_icmp {
                "gateway drops ICMP (forwarding fine)".to_string()
            } else if loss >= th::LOSS_DOWN_PCT {
                format!("gateway unresponsive ({loss:.0}% loss)")
            } else if loss >= th::LOSS_BAD_PCT {
                format!("gateway losing packets ({loss:.0}% loss)")
            } else if uniform {
                format!(
                    "access link congested — latency inflated on every path ({} vs {})",
                    fmt_ms(g.stats(th::RECENT).mean),
                    inflation_reference(g, gw_norm_ms)
                )
            } else {
                format!(
                    "gateway latency inflated ({} vs {})",
                    fmt_ms(g.stats(th::RECENT).mean),
                    inflation_reference(g, gw_norm_ms)
                )
            };
            let mut evidence = vec![format!(
                "gateway {}: {:.0}% loss, last {}",
                g.addr,
                loss,
                fmt_ms(g.last_rtt_ms)
            )];
            evidence.push(if gw_drops_icmp {
                format!(
                    "{fine} anchors reachable through it — it forwards, it just won't answer pings"
                )
            } else if uniform {
                format!(
                    "{inflated_anchors} of {} anchors inflated with it — the shared first hop, not the gateway box or the internet",
                    with_data.len()
                )
            } else if fine >= 2 && bad.is_empty() {
                format!("but {fine} anchors reachable — gateway may just deprioritise ICMP")
            } else {
                format!("anchors: {} ok, {} failing", fine, bad.len())
            });
            // Whose load is it? The same attribution honesty the speed test
            // gets: when this machine is saturating the link, say so instead
            // of blaming the network — and when it is quiet, say that too,
            // because then the congestion is other users or the AP.
            if !gw_drops_icmp && loss < th::LOSS_BAD_PCT {
                match own_load(s) {
                    OwnLoad::Loaded(load) => evidence.push(format!(
                        "this machine is loading the link ({load}) — likely self-induced bufferbloat"
                    )),
                    // Capacity here may be unknown or shared, so the claim
                    // stays hedged — but "quiet" would be a lie during an
                    // ISO download.
                    OwnLoad::Busy(load) => evidence.push(format!(
                        "this machine is moving {load} — its own traffic may be part of the congestion"
                    )),
                    OwnLoad::Quiet if uniform => evidence.push(
                        "this machine is quiet — congestion from other users or the AP".to_string(),
                    ),
                    OwnLoad::Quiet => {}
                }
                // A location that does this every evening should say so: the
                // incident history already knows when episodes cluster here.
                if let Some(h) = s.history_summary()
                    && let Some((hour, n)) = h.cluster
                {
                    use chrono::Timelike;
                    let now_hour = chrono::Local::now().hour();
                    if (0..3).any(|k| (hour + k) % 24 == now_hour) {
                        evidence.push(format!(
                            "the usual pattern here — {n} of {} past episodes started {:02}–{:02}h",
                            h.episodes,
                            hour,
                            (hour + 3) % 24
                        ));
                    }
                }
            }
            // "vs your normal here" — the baseline agreeing hardens the claim.
            if let Some(b) = baseline
                && let (Some(cur), Some(normal)) = (g.stats(th::RECENT).mean, b.gateway_ms)
                && crate::baseline::well_above(cur, normal)
            {
                evidence.push(format!(
                    "gateway {cur:.0}ms vs ~{normal:.0}ms normal at {} ({:.1}×)",
                    b.display_name(),
                    cur / normal.max(0.1)
                ));
                // Independent corroboration hardens the claim by one level.
                confidence = match confidence {
                    Confidence::Weak => Confidence::Likely,
                    _ => Confidence::Strong,
                };
            }
            findings.push(Finding {
                cause: Cause::GatewayLan,
                severity,
                confidence,
                summary,
                evidence,
                subject: String::new(),
                symptom: false,
                since: None,
            });
        }
    }

    // --- physical link (Wi-Fi radio / cable errors) ---
    // `None` while the window holds too few frames to rate: a quiet link is
    // not a clean link, but it is not a dirty one either.
    let err_pct = s.link_errors.error_pct();
    if s.netinfo.medium == LinkMedium::WiFi && s.signal.present {
        let rssi = s.signal.rssi_dbm;
        let low_snr = s
            .signal
            .noise_dbm
            .is_some_and(|noise| rssi - noise < th::SNR_MIN_DB);
        let weak = rssi <= th::RSSI_BAD_DBM || low_snr;
        if weak || err_pct.is_some_and(|e| e >= th::WIFI_ERR_BAD_PCT) {
            let hurting = !gw_fine && gw_health != Health::NoData && !gw_drops_icmp;
            let mut evidence = vec![format!(
                "rssi {rssi} dBm{}, tx {:.0} Mb/s{}",
                s.signal
                    .noise_dbm
                    .map(|n| format!(" (noise {n}, SNR {})", rssi - n))
                    .unwrap_or_default(),
                s.signal.tx_rate_mbps,
                rx_rate_note(s, ", ")
            )];
            if let Some(b) = baseline
                && let Some(normal) = b.rssi_dbm
                && (rssi as f64) < normal - 10.0
            {
                evidence.push(format!(
                    "rssi {rssi} dBm vs ~{normal:.0} dBm normal at {}",
                    b.display_name()
                ));
            }
            if let Some(e) = err_pct.filter(|e| *e >= th::WIFI_ERR_WARN_PCT) {
                evidence.push(format!("interface errors: {e:.1}% of frames"));
            }
            // Contrast: the gateway suffers with it. Corroboration: the radio
            // is unambiguously bad, or the baseline says this is far below
            // this network's normal.
            let baseline_worse = baseline
                .and_then(|b| b.rssi_dbm)
                .is_some_and(|normal| (rssi as f64) < normal - 10.0);
            // Name what actually failed: a finding raised by frame errors on a
            // strong signal must not read "weak (rssi -43 dBm)" — rssi is
            // evidence, not necessarily the trigger.
            let (hurt_summary, note_summary) = match (
                weak,
                err_pct.filter(|e| *e >= th::WIFI_ERR_WARN_PCT),
            ) {
                (true, Some(e)) => (
                    format!("Wi-Fi link is weak (rssi {rssi} dBm) and losing frames ({e:.1}%)"),
                    format!("Wi-Fi signal weak (rssi {rssi} dBm) and erroring ({e:.1}%)"),
                ),
                (true, None) => (
                    format!("Wi-Fi link is weak (rssi {rssi} dBm)"),
                    format!("Wi-Fi signal weak (rssi {rssi} dBm)"),
                ),
                (false, Some(e)) => (
                    format!(
                        "Wi-Fi link is losing frames ({e:.1}% errors — signal is fine at rssi {rssi} dBm)"
                    ),
                    format!("Wi-Fi link is erroring ({e:.1}% of frames — signal is fine)"),
                ),
                (false, None) => unreachable!("the branch requires weak || err_bad"),
            };
            findings.push(if hurting {
                Finding {
                    cause: Cause::WifiLink,
                    severity: Severity::Degraded,
                    confidence: judge(true, rssi <= th::RSSI_AWFUL_DBM || baseline_worse, false),
                    summary: hurt_summary,
                    evidence,
                    subject: String::new(),
                    symptom: false,
                    since: None,
                }
            } else {
                Finding {
                    cause: Cause::WifiLink,
                    severity: Severity::Info,
                    confidence: Confidence::Weak,
                    summary: format!("{note_summary} — not yet hurting"),
                    evidence,
                    subject: String::new(),
                    symptom: false,
                    since: None,
                }
            });
        }
    } else if s.netinfo.medium.is_wired()
        && let Some(e) = err_pct
        && e >= th::WIRED_ERR_WARN_PCT
    {
        // A wire should run at zero. From a tenth of a percent it is worth a
        // note; from one percent frames are being lost before IP sees them.
        let bad = e >= th::WIRED_ERR_BAD_PCT;
        findings.push(Finding {
            cause: Cause::WiredLink,
            severity: if bad {
                Severity::Degraded
            } else {
                Severity::Info
            },
            confidence: Confidence::Likely,
            summary: if bad {
                format!("link errors ({e:.1}% of frames)")
            } else {
                format!("link errors creeping in ({e:.2}% of frames)")
            },
            evidence: vec![
                format!(
                    "{}: {} rx / {} tx errors since start — bad cable or duplex mismatch territory",
                    s.link_errors.iface, s.link_errors.rx_err_total, s.link_errors.tx_err_total
                ),
                format!(
                    "share judged over the last {:.0} s; a healthy wire runs at zero",
                    crate::app::LinkErrors::WINDOW_SECS
                ),
            ],
            subject: String::new(),
            symptom: false,
            since: None,
        });
    }

    // --- DNS ---
    // Judged on the recent window, like ICMP: a resolver that died a minute ago
    // must read as failing now, and one that recovered must stop.
    let probes: Vec<&crate::app::DnsProbe> = s
        .dns
        .iter()
        .filter(|p| !p.reference && p.recent_len() >= th::DNS_MIN_SAMPLES)
        .collect();
    let references: Vec<&crate::app::DnsProbe> = s
        .dns
        .iter()
        .filter(|p| p.reference && p.recent_len() >= th::DNS_MIN_SAMPLES)
        .collect();
    let failing = |p: &crate::app::DnsProbe| p.failing(th::DNS_FAIL_PCT);
    // Any one reference answering proves outside DNS gets out (and, further
    // down, that the internet path is up at all); only all of them failing
    // is the filter — one provider having a bad day is not a network fact.
    let reference_ok = references.iter().any(|r| !failing(r));
    let reference_dead = !references.is_empty() && references.iter().all(|r| failing(r));
    let reference_name = || {
        references
            .iter()
            .find(|r| !failing(r))
            .map(|r| r.server.to_string())
            .unwrap_or_default()
    };
    if !probes.is_empty() {
        let slow =
            |p: &crate::app::DnsProbe| p.recent_mean_ms().is_some_and(|m| m > th::DNS_BAD_MS);
        let n_fail = probes.iter().filter(|p| failing(p)).count();
        let n_slow = probes.iter().filter(|p| !failing(p) && slow(p)).count();
        // Contrast: ping works, names don't. Corroboration: the HTTP check —
        // which resolves a hostname — is failing too. Contradiction: the
        // gateway or the anchors are down as well, so DNS is a symptom.
        let http_ok = matches!(s.http.v4, crate::app::FamilyProbe::Ok(_))
            || matches!(s.http.v6, crate::app::FamilyProbe::Ok(_));
        let http_failing = matches!(s.http.v4, crate::app::FamilyProbe::Fail(_))
            && !matches!(s.http.v6, crate::app::FamilyProbe::Ok(_));
        let dns_symptom = no_link || (gw_health == Health::Bad && !gw_drops_icmp) || bad.len() >= 2;
        let confidence = judge(fine >= 2, http_failing, dns_symptom);
        let mut evidence: Vec<String> = probes
            .iter()
            .map(|p| {
                format!(
                    "resolver {}: mean {}, {:.0}% failed recently{}",
                    p.server,
                    fmt_ms(p.recent_mean_ms()),
                    p.fail_pct(),
                    if p.status.is_empty() {
                        String::new()
                    } else {
                        format!(" ({})", p.status)
                    }
                )
            })
            .collect();
        if let Some(b) = baseline
            && let Some(normal) = b.dns_ms
        {
            let worst = probes
                .iter()
                .filter_map(|p| p.recent_mean_ms())
                .fold(0.0_f64, f64::max);
            if worst > normal * 3.0 && worst > th::DNS_WARN_MS {
                evidence.push(format!(
                    "DNS {worst:.0}ms vs ~{normal:.0}ms normal at {}",
                    b.display_name()
                ));
            }
        }
        if web_lookup_failed(s) {
            evidence.push(
                "the web check could not resolve its hostname either — the browser's view of the same fault"
                    .to_string(),
            );
        }
        // A working HTTP probe *proves* names resolve — it fetched a hostname
        // through the system resolver. When octomon's own resolver probes fail
        // anyway (link-local quirks, port-53 filtering on carrier networks),
        // the honest claim is "probes blocked", not "DNS down".
        let names_resolve = http_ok;
        if n_fail == probes.len() && names_resolve {
            let mut evidence = evidence.clone();
            evidence.push("HTTP check fetched a hostname fine — resolution itself works".into());
            // Loopback resolvers are a DNS filter/proxy on this machine
            // (AdGuard-style 127.0.2.x is the classic signature): it answers
            // the OS but not necessarily octomon's probes. Name the situation
            // rather than reporting a generic failure.
            let all_local = probes.iter().all(|p| p.server.is_loopback());
            findings.push(Finding {
                cause: Cause::Dns,
                severity: Severity::Info,
                confidence: Confidence::Weak,
                summary: if all_local {
                    "a local DNS proxy handles resolution — probes not answerable".to_string()
                } else {
                    "resolver probes blocked on this network — names still resolve".to_string()
                },
                evidence,
                subject: String::new(),
                symptom: false,
                since: None,
            });
        } else if n_fail == probes.len() {
            // The reference resolver is the discriminator: it answering means
            // DNS as such works and *these* resolvers are the fault.
            let (summary, confidence) = if reference_ok {
                evidence.push(format!(
                    "reference resolver {} answers fine — the configured resolvers are the problem",
                    reference_name()
                ));
                (
                    format!(
                        "your DNS resolvers not answering — {} works: switch DNS to it",
                        reference_name()
                    ),
                    judge(fine >= 2, true, dns_symptom),
                )
            } else {
                (
                    format!("DNS not answering (all {} resolvers failing)", probes.len()),
                    confidence,
                )
            };
            findings.push(Finding {
                cause: Cause::Dns,
                severity: Severity::Down,
                confidence,
                summary,
                evidence,
                subject: String::new(),
                symptom: dns_symptom,
                since: None,
            });
        } else if n_fail + n_slow == probes.len() {
            findings.push(Finding {
                cause: Cause::Dns,
                severity: Severity::Degraded,
                confidence,
                summary: "DNS slow on every resolver".to_string(),
                evidence,
                subject: String::new(),
                symptom: dns_symptom,
                since: None,
            });
        } else if n_fail > 0 {
            // Which resolver failed decides what this means. A public one
            // down while the LAN's answers is a footnote. The LAN's own
            // resolver down while public ones answer is the network's DNS
            // gone: internet names still resolve, but the NAS, the printer
            // and this network's own domain live only on that server — and
            // when it is first in the OS order, every lookup waits on its
            // timeout before the next resolver is even tried.
            let local_down: Vec<&crate::app::DnsProbe> = probes
                .iter()
                .copied()
                .filter(|p| failing(p) && s.is_lan_addr(p.server))
                .collect();
            if let Some(p) = local_down.first() {
                let first_in_order = s
                    .netinfo
                    .dns
                    .first()
                    .is_some_and(|d| *d == p.server.to_string());
                // Two lines at most above the readings: what is lost, and
                // (when it applies) why everything else got slower too.
                let domains = s.netinfo.dns_search.join(", ");
                let mut evidence = evidence.clone();
                evidence.insert(
                    0,
                    if domains.is_empty() {
                        format!("LAN names (NAS, printer) resolve only via {}", p.server)
                    } else {
                        format!(
                            "{domains} names (NAS, printer) resolve only via {}",
                            p.server
                        )
                    },
                );
                if first_in_order {
                    evidence.insert(
                        1,
                        "first in resolver order: every lookup waits on its timeout first"
                            .to_string(),
                    );
                }
                // When the wait is long enough that the web check itself ran
                // out of time, "internet OK" is not what the user sees.
                let stalling = first_in_order && http_failing;
                if stalling {
                    evidence.insert(
                        2,
                        "the web check failed too: lookups are stalling on it, the internet itself is fine".to_string(),
                    );
                }
                findings.push(Finding {
                    cause: Cause::LocalDns,
                    severity: Severity::Degraded,
                    // Contrast: public resolvers and the web check work while
                    // the LAN's resolver does not. Corroboration: it is the
                    // resolver the OS puts first — the one the network gave.
                    confidence: judge(fine >= 2 || http_ok, first_in_order, dns_symptom),
                    summary: if stalling {
                        format!(
                            "local DNS {} down and asked first — every lookup waits on its timeout",
                            p.server
                        )
                    } else {
                        format!(
                            "local DNS {} down — internet OK, local names won't resolve",
                            p.server
                        )
                    },
                    evidence,
                    subject: p.server.to_string(),
                    symptom: dns_symptom,
                    since: None,
                });
            } else {
                // The one the OS asks first matters more than the others:
                // glibc waits on its timeout before the next is even tried,
                // so with it dead every lookup is seconds late and the web
                // check (which resolves a hostname) runs past its deadline.
                // Found by the rig: wg-quick's policy rule swallows the v4
                // route to Tailscale's MagicDNS, the v6 one still answers.
                // The web check failing is what makes this a degradation;
                // a resolver that falls back fast (macOS asks them all at
                // once) is the footnote it always was.
                let first_dead = probes
                    .iter()
                    .copied()
                    .find(|p| failing(p) && s.netinfo.dns.first() == Some(&p.server.to_string()));
                match first_dead {
                    Some(p) if http_failing => {
                        let other = probes
                            .iter()
                            .find(|q| !failing(q))
                            .map(|q| q.server.to_string())
                            .unwrap_or_default();
                        let mut evidence = evidence.clone();
                        evidence.insert(
                            0,
                            "first in resolver order: every lookup waits on its timeout before the next resolver is tried"
                                .to_string(),
                        );
                        evidence.insert(
                            1,
                            format!(
                                "the web check failed ({}) while {other} answers — lookups are stalling, not blocked",
                                match &s.http.v4 {
                                    crate::app::FamilyProbe::Fail(r) => r.as_str(),
                                    _ => "",
                                }
                            ),
                        );
                        findings.push(Finding {
                            cause: Cause::Dns,
                            severity: Severity::Degraded,
                            confidence: judge(fine >= 2, true, dns_symptom),
                            summary: format!(
                                "first DNS resolver {} not answering — every lookup waits on its timeout, {other} works",
                                p.server
                            ),
                            evidence,
                            subject: p.server.to_string(),
                            symptom: dns_symptom,
                            since: None,
                        });
                    }
                    _ => findings.push(Finding {
                        cause: Cause::Dns,
                        severity: Severity::Info,
                        confidence: Confidence::Weak,
                        summary: format!(
                            "{n_fail} of {} DNS resolvers failing — others fine",
                            probes.len()
                        ),
                        evidence,
                        subject: String::new(),
                        symptom: false,
                        since: None,
                    }),
                }
            }
        }
    }

    // Outside DNS filtered while the network's own works: a fact about this
    // network worth knowing (apps with their own resolver settings will fail).
    let system_ok = !probes.is_empty() && probes.iter().all(|p| !failing(p));
    if reference_dead && system_ok && !no_link {
        let names: Vec<String> = references.iter().map(|r| r.server.to_string()).collect();
        let mut evidence: Vec<String> = references
            .iter()
            .map(|r| {
                format!(
                    "{}: {:.0}% of recent queries failed ({})",
                    r.server,
                    r.fail_pct(),
                    r.status
                )
            })
            .collect();
        evidence.push(
            "port 53 to the internet is filtered; anything configured to use its own DNS will fail here"
                .to_string(),
        );
        findings.push(Finding {
            cause: Cause::Dns,
            severity: Severity::Info,
            confidence: judge(true, names.len() >= 2, false),
            summary: format!(
                "outside resolvers blocked — {} unreachable while this network's DNS works",
                names.join(" and ")
            ),
            evidence,
            subject: "reference".to_string(),
            symptom: false,
            since: None,
        });
    }

    // Hijack: a name that cannot exist came back with an address.
    let hijackers: Vec<&crate::app::DnsProbe> =
        s.dns.iter().filter(|p| p.hijack == Some(true)).collect();
    if !hijackers.is_empty() {
        let names: Vec<String> = hijackers.iter().map(|p| p.server.to_string()).collect();
        // Corroboration: the reference resolver, asked the same, said NXDOMAIN
        // — so it is these resolvers, not the network, doing it.
        let reference_honest = references.iter().any(|r| r.hijack == Some(false));
        let all_hijack = s.dns.iter().all(|p| p.hijack != Some(false));
        findings.push(Finding {
            cause: Cause::DnsHijack,
            severity: Severity::Degraded,
            confidence: judge(true, reference_honest, false),
            summary: if hijackers.iter().all(|p| p.reference) {
                "DNS answers redirected on this network — even the reference resolver's misses come back with an address".to_string()
            } else {
                format!("resolver {} redirects non-existent names to an address", names.join(", "))
            },
            evidence: vec![
                "a random name that cannot exist resolved to an address instead of NXDOMAIN".to_string(),
                if reference_honest {
                    "the reference resolver answered NXDOMAIN for the same kind of name".to_string()
                } else if all_hijack {
                    "every resolver does it, the reference included — the network intercepts DNS".to_string()
                } else {
                    "typo'd hostnames land on a search/ad page; software relying on a name not resolving misbehaves".to_string()
                },
            ],
            subject: String::new(),
            symptom: false,
            since: None,
        });
    }

    // --- beyond the gateway: wide internet vs a specific destination ---
    let wide = gw_fine && bad.len() >= 2 && bad.len() * 2 >= with_data.len();
    if wide {
        let all_down = bad
            .iter()
            .all(|t| t.recent_loss_pct(th::RECENT) >= th::LOSS_DOWN_PCT);
        let severity = if all_down {
            Severity::Down
        } else {
            Severity::Degraded
        };
        let mut evidence: Vec<String> = vec![format!(
            "gateway fine ({}, {:.0}% loss) but {} of {} anchors failing",
            fmt_ms(gw.and_then(|g| g.last_rtt_ms)),
            gw.map(|g| g.recent_loss_pct(th::RECENT)).unwrap_or(0.0),
            bad.len(),
            with_data.len()
        )];
        for t in &bad {
            evidence.push(format!(
                "{} ({}): {:.0}% loss",
                t.label,
                t.addr,
                t.recent_loss_pct(th::RECENT)
            ));
        }
        // Localise with the hop monitor when one is running: loss that begins
        // within the first few hops is the ISP's segment, not the wide internet.
        // "Begins" means it persists to every later hop that answers — a lossy
        // hop followed by clean ones is only rate-limiting its own ICMP replies
        // while forwarding fine, the oldest false positive in path analysis.
        // The same rule reads the discovered hop rows when no monitor is
        // running; the monitor only sees more of the path.
        let (path, _) = path_hops(s);
        let loss_of = |h: &PathHop| h.loss.filter(|_| h.samples >= 10);
        // `wide` is the v4 consensus, so only the v4 path can explain it.
        let early_bad_hop = path
            .iter()
            .filter(|h| !h.beyond && !h.v6 && h.ttl >= 2 && h.ttl <= 4)
            .find(|h| {
                let Some(loss) = loss_of(h) else { return false };
                if loss < th::LOSS_BAD_PCT {
                    return false;
                }
                let mut later = path
                    .iter()
                    .filter(|o| !o.beyond && !o.v6 && o.ttl > h.ttl)
                    .filter_map(loss_of)
                    .peekable();
                // No measured hop beyond it: the destinations are failing
                // (we are inside `wide`), so the loss did carry through.
                later.peek().is_none() || later.all(|l| l >= th::LOSS_BAD_PCT)
            });
        if let Some(h) = early_bad_hop {
            let addr = h
                .addr
                .map(|a| a.to_string())
                .unwrap_or_else(|| "?".to_string());
            evidence.push(format!("loss begins at hop {} ({})", h.ttl, addr));
            evidence.push("loss persists on every later hop — not ICMP rate-limiting".to_string());
            findings.push(Finding {
                cause: Cause::IspHop,
                severity,
                confidence: judge(true, true, false),
                summary: format!("ISP path degraded — loss begins at hop {} ({addr})", h.ttl),
                evidence,
                subject: String::new(),
                symptom: false,
                since: None,
            });
        } else {
            let http_failing = matches!(s.http.v4, crate::app::FamilyProbe::Fail(_))
                && !matches!(s.http.v6, crate::app::FamilyProbe::Ok(_));
            findings.push(Finding {
                cause: Cause::WideInternet,
                severity,
                confidence: judge(true, http_failing || bad.len() == with_data.len(), false),
                summary: format!(
                    "internet {} beyond the gateway ({} of {} anchors failing)",
                    if all_down { "unreachable" } else { "degraded" },
                    bad.len(),
                    with_data.len()
                ),
                evidence,
                subject: String::new(),
                symptom: false,
                since: None,
            });
        }
    } else if gw_health != Health::Bad && fine >= 2 {
        // Consensus says the connection works; whatever is bad is *that*
        // place — a failing anchor, or one of the user's own targets.
        let n_bad = bad.len() + own_bad.len();
        for (t, on_jury) in bad
            .iter()
            .map(|t| (t, true))
            .chain(own_bad.iter().map(|t| (t, false)))
        {
            let loss = t.recent_loss_pct(th::RECENT);
            let unreachable = loss >= th::LOSS_DOWN_PCT;
            // A target that has never answered a ping on this network is
            // not "unreachable": it may simply not answer ICMP — game
            // servers, cloud VMs and load balancers routinely don't, and
            // the game or the site works regardless. A handshake on its
            // port 443 proves as much. Silence is a note about the host,
            // not a fault of the connection; a target that *answered and
            // then stopped* is a real disappearance — over ICMP, or over
            // the web: a host whose site answered and has since gone dark
            // has gone away whatever its pings ever did. A site that still
            // answers is the opposite, proof the host is up and merely quiet
            // (found in the field: an AWS game server serving HTTPS read
            // "unreachable" for exactly that reason).
            let web_out = t.web.status == crate::app::WebStatus::Web && t.web.fails >= 2;
            let web_answers = t.web.status == crate::app::WebStatus::Web && t.web.fails == 0;
            let silent = t.recv == 0 && !web_out;
            let tcp_answers = t.tcp.window.len() >= th::MIN_SAMPLES
                && t.tcp.recent_loss_pct(th::RECENT) < th::LOSS_DOWN_PCT;
            let what = if silent {
                "doesn't answer pings".to_string()
            } else if unreachable {
                "unreachable".to_string()
            } else {
                format!("degraded ({loss:.0}% loss)")
            };
            // Corroboration: its web service is unanswered too, or it is the
            // only one out while several others answer.
            let mut evidence = vec![if silent {
                format!(
                    "{} ({}): no reply to {} ping{} on this network — the host may not answer ICMP at all",
                    t.label,
                    t.addr,
                    t.sent,
                    if t.sent == 1 { "" } else { "s" }
                )
            } else {
                format!("{} ({}): {loss:.0}% loss", t.label, t.addr)
            }];
            if silent && web_answers {
                evidence.push("its web service answers — it is up, just quiet".to_string());
            } else if silent && tcp_answers {
                evidence
                    .push("it completes tcp :443 handshakes — it is up, just quiet".to_string());
            }
            evidence.push(format!("{fine} anchors fine, gateway fine"));
            findings.push(Finding {
                cause: Cause::SingleDestination,
                // The connection is fine by construction here — this is about
                // one far end. Some loss to one target is a note; only a
                // destination that has gone entirely is worth more, and even
                // then it is that place's problem, not this machine's.
                // And a target the user added is *never* more than a note:
                // the footer and the session bar describe the connection,
                // and "your connection is fine" painted amber contradicts
                // itself. An anchor that has gone is a different matter —
                // a provider the internet is judged by, unreachable from
                // here, is worth a caution about the path.
                severity: if unreachable && !silent && on_jury {
                    Severity::Degraded
                } else {
                    Severity::Info
                },
                confidence: judge(true, web_out || (n_bad == 1 && fine >= 3), false),
                summary: format!("{} {what} — your connection is fine", t.label),
                evidence,
                subject: t.label.clone(),
                symptom: false,
                since: None,
            });
        }
    }

    // --- devices on the LAN: never an internet question ---
    for t in &lan_targets {
        if probe_health(t, None, None) != Health::Bad {
            continue;
        }
        let loss = t.recent_loss_pct(th::RECENT);
        // If the whole LAN is unreachable this is the gateway's story — unless
        // the "unreachable" gateway is demonstrably forwarding (ICMP policy).
        let symptom = no_link || (gw_health == Health::Bad && !gw_drops_icmp);
        findings.push(Finding {
            cause: Cause::SingleDestination,
            severity: Severity::Degraded,
            confidence: judge(
                gw_fine || gw_drops_icmp,
                (gw_fine || gw_drops_icmp) && fine >= 2,
                symptom,
            ),
            summary: format!("{} (on your local network) unreachable — {loss:.0}% loss", t.label),
            evidence: vec![
                format!(
                    "{} ({}) is on this network, not across the internet",
                    t.label, t.addr
                ),
                if gw_fine {
                    "gateway answers, so the LAN itself is up — that device is the place to look"
                        .to_string()
                } else if gw_drops_icmp {
                    "gateway drops ICMP but forwards fine, so the LAN is up — that device is the place to look"
                        .to_string()
                } else {
                    "gateway not answering either".to_string()
                },
            ],
            subject: t.label.clone(),
            symptom,
            since: None,
        });
    }

    // --- HTTP layer: portals, filtered web traffic, broken IPv6 ---
    {
        use crate::app::FamilyProbe as FP;
        let http = &s.http;
        let captive = [&http.v4, &http.v6].into_iter().find_map(|f| match f {
            FP::Captive(loc) => Some(loc.clone()),
            _ => None,
        });
        // Two witnesses to IPv6: the web check over v6, and pings to the
        // anchors' v6 twins (present while the link holds a global v6
        // address). Either failing while v4 works is the break. The web
        // answering over v6 overrules dead pings: that is ICMPv6 filtered,
        // not v6 broken.
        let v6_anchors: Vec<&TargetStat> = s
            .targets
            .iter()
            .filter(|t| t.is_v6_anchor() && t.window.len() >= th::MIN_SAMPLES)
            .collect();
        let v6_pings_dead = !v6_anchors.is_empty()
            && v6_anchors
                .iter()
                .all(|t| t.recent_loss_pct(th::RECENT) >= th::LOSS_DOWN_PCT);
        let v6_web_failed = matches!(http.v6, FP::Fail(_));
        // The v6 router itself, when discovery could probe it: the hop that
        // says whether a break is at the router or beyond it.
        let v6_gw = s
            .targets
            .iter()
            .find(|t| t.is_v6_gateway() && t.window.len() >= th::MIN_SAMPLES);
        let v6_gw_dead = v6_gw.is_some_and(|g| g.recent_loss_pct(th::RECENT) >= th::LOSS_DOWN_PCT);
        let v6_gw_ok = v6_gw.is_some_and(|g| g.recent_loss_pct(th::RECENT) < th::LOSS_DOWN_PCT);
        let v6_break: Option<String> = match (&http.v4, &http.v6) {
            (FP::Ok(v4_ms), FP::Fail(reason)) => {
                Some(format!("v6 probe: {reason} · v4 probe: ok {v4_ms:.0}ms"))
            }
            (_, FP::Ok(_)) => None,
            _ if v6_pings_dead && fine >= 2 => Some(format!(
                "pings to {} IPv6 anchor{} unanswered ({}) while {fine} v4 anchors answer",
                v6_anchors.len(),
                if v6_anchors.len() == 1 { "" } else { "s" },
                v6_anchors
                    .iter()
                    .map(|t| t.addr.to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            )),
            _ => None,
        };
        if let Some(location) = captive {
            let mut evidence = vec![format!(
                "{} connectivity check answered with a sign-in page",
                http.provider
            )];
            if let Some(loc) = location {
                evidence.push(format!("redirected to {loc}"));
            }
            findings.push(Finding {
                cause: Cause::CaptivePortal,
                severity: Severity::Down,
                confidence: Confidence::Strong,
                summary: "captive portal — open this network's sign-in page".to_string(),
                evidence,
                subject: String::new(),
                symptom: false,
                since: None,
            });
        } else if let Some(first_evidence) = v6_break {
            // Where along the way v6 breaks — the fix differs at each point.
            let no_v6_gateway = s.netinfo.gateway_ipv6.is_empty();
            let v6_dns: Vec<&crate::app::DnsProbe> = s
                .dns
                .iter()
                .filter(|p| {
                    !p.reference && p.server.is_ipv6() && p.recent_len() >= th::DNS_MIN_SAMPLES
                })
                .collect();
            let v6_dns_dead =
                !v6_dns.is_empty() && v6_dns.iter().all(|p| p.failing(th::DNS_FAIL_PCT));
            let mut evidence = vec![first_evidence];
            if v6_web_failed && v6_pings_dead {
                evidence.push(format!(
                    "pings to {} IPv6 anchor{} unanswered as well ({})",
                    v6_anchors.len(),
                    if v6_anchors.len() == 1 { "" } else { "s" },
                    v6_anchors
                        .iter()
                        .map(|t| t.addr.to_string())
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
            let through_tunnel = s.netinfo.tunnel_label().is_some();
            let (where_, corroborated) = if let Some(vpn) = s.netinfo.tunnel_label() {
                // Point-to-point tunnels have no router and no v6 gateway by
                // design — "at the router" would send the user to a box that
                // doesn't exist. The VPN either carries v6 or it doesn't.
                evidence.push(format!(
                    "traffic goes through {vpn} — whether IPv6 works is the tunnel's doing, not the LAN's"
                ));
                ("the VPN tunnel isn't carrying IPv6", false)
            } else if no_v6_gateway {
                evidence.push(
                    "this interface has a global IPv6 address but no IPv6 default router — the router advertises addresses without a route"
                        .to_string(),
                );
                ("at the router: address but no route", true)
            } else if v6_gw_dead {
                evidence.push(format!(
                    "the IPv6 router {} does not answer pings",
                    v6_gw.map(|g| g.addr.to_string()).unwrap_or_default()
                ));
                ("at the router: the v6 gateway doesn't answer", true)
            } else if v6_dns_dead {
                evidence.push(format!(
                    "the IPv6 resolver{} ({}) not answering either",
                    if v6_dns.len() == 1 { "" } else { "s" },
                    v6_dns
                        .iter()
                        .map(|p| p.server.to_string())
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
                ("beyond the router: nothing over v6 answers", true)
            } else if v6_gw_ok {
                evidence.push(format!(
                    "the IPv6 router {} answers pings ({}) — the break is beyond it",
                    v6_gw.map(|g| g.addr.to_string()).unwrap_or_default(),
                    fmt_ms(v6_gw.and_then(|g| g.stats(th::RECENT).mean))
                ));
                (
                    "beyond the router: the v6 gateway answers, nothing past it does",
                    true,
                )
            } else {
                evidence.push(format!(
                    "IPv6 router {} is configured; the break is upstream of it",
                    s.netinfo.gateway_ipv6
                ));
                ("upstream of the router", false)
            };
            evidence.push(
                "browsers try v6 first and fall back, adding delay to every request".to_string(),
            );
            // Through a tunnel this is a note, not a degradation: a tunnel
            // that carries only v4 is how that tunnel is configured, the
            // same working-as-built state as a v4-only LAN (which raises
            // nothing at all — the v6 probe is simply not applicable there).
            // The only difference is that the tunnel handed out a v6
            // address it then does not route. Note-class keeps the footer
            // and the session bar green while the finding still stands in
            // the analysis; a router or ISP that breaks v6 is a fault worth
            // the yellow.
            findings.push(Finding {
                cause: Cause::Ipv6Broken,
                severity: if through_tunnel {
                    Severity::Info
                } else {
                    Severity::Degraded
                },
                // Both witnesses agreeing is corroboration in itself.
                confidence: judge(
                    true,
                    corroborated || (v6_web_failed && v6_pings_dead),
                    false,
                ),
                summary: format!("IPv6 broken while IPv4 works — {where_}"),
                evidence,
                subject: String::new(),
                symptom: false,
                since: None,
            });
        } else if let (FP::Fail(reason), FP::Ok(v6_ms)) = (&http.v4, &http.v6) {
            // The mirror image is rarer but real (a v4 firewall rule, a broken
            // NAT) and would otherwise leave the Http rung at Warn with no story.
            findings.push(Finding {
                cause: Cause::HttpBlocked,
                severity: Severity::Degraded,
                confidence: judge(true, fine >= 2, false),
                summary: "IPv4 web broken while IPv6 works".to_string(),
                evidence: vec![
                    format!("v4 probe: {reason} · v6 probe: ok {v6_ms:.0}ms"),
                    "IPv6-capable sites still load; anything IPv4-only does not".to_string(),
                ],
                subject: String::new(),
                symptom: false,
                since: None,
            });
        } else if matches!(http.v4, FP::Fail(_)) && !matches!(http.v6, FP::Ok(_)) && fine >= 2 {
            let reason = match &http.v4 {
                FP::Fail(r) => r.clone(),
                _ => String::new(),
            };
            let lookup_failed = web_lookup_failed(s);
            // The web check never got as far as a connection: it could not
            // resolve its hostname, or it ran out of time, which with a
            // resolver stalling every lookup is the same thing seen later.
            // With a DNS finding already standing above, the failure is that
            // finding's own evidence (it cites it), not a second fault with a
            // firewall story.
            let dns_has_the_floor = (lookup_failed || reason == "timeout")
                && findings.iter().any(|f| {
                    matches!(f.cause, Cause::Dns | Cause::LocalDns) && f.severity != Severity::Info
                });
            // A configured proxy that works turns this from a fault into how
            // this network is meant to be used.
            let proxied_ok = matches!(http.via_proxy, FP::Ok(_));
            let proxy_desc = s.proxy.as_ref().map(|p| p.describe()).unwrap_or_default();
            if dns_has_the_floor {
                // Nothing to add.
            } else if lookup_failed && probes.iter().any(|p| !failing(p)) {
                // The resolvers answer octomon's direct queries, yet the
                // system resolver path the web check (and every browser) goes
                // through fails: a stub, nsswitch or search-domain problem on
                // this machine rather than the network's DNS. Without DNS
                // probe data there is no contrast to draw, and the generic
                // finding below carries the lookup reason as it is.
                findings.push(Finding {
                    cause: Cause::LocalDns,
                    severity: Severity::Degraded,
                    confidence: judge(true, false, false),
                    summary: "names fail to resolve for applications while the resolvers answer direct queries".to_string(),
                    evidence: vec![
                        format!("HTTP probe: {reason} on two independent endpoints; octomon's own queries to the resolvers succeed"),
                        "the system resolver path (a local stub, nsswitch, search domains) is the difference".to_string(),
                    ],
                    subject: String::new(),
                    symptom: false,
                    since: None,
                });
            } else if proxied_ok {
                findings.push(Finding {
                    cause: Cause::HttpBlocked,
                    severity: Severity::Info,
                    confidence: judge(true, true, false),
                    summary: "direct web blocked — this network requires the configured proxy, which works".to_string(),
                    evidence: vec![
                        format!("direct HTTP probe failed ({reason}); the same check via {proxy_desc} succeeded"),
                        "browsers and apps that follow the system proxy are fine; anything going direct is not".to_string(),
                    ],
                    subject: String::new(),
                    symptom: false,
                    since: None,
                });
            } else {
                let mut evidence = vec![
                    format!("HTTP probe failed ({reason}) on two independent endpoints"),
                    format!("{fine} anchors answer ICMP normally"),
                ];
                if let Some(p) = &s.proxy {
                    evidence.push(match &http.via_proxy {
                        FP::Fail(r) => format!("via the configured proxy {}: also failing ({r})", p.describe()),
                        _ => format!("a proxy is configured ({}) — browsers use it; octomon's check is direct", p.describe()),
                    });
                }
                findings.push(Finding {
                    cause: Cause::HttpBlocked,
                    severity: Severity::Degraded,
                    // Contrast: ping works. Corroboration: a second, independent
                    // provider was consulted before the failure was reported.
                    confidence: judge(true, true, false),
                    summary: "web traffic blocked while ping works — proxy or firewall".to_string(),
                    evidence,
                    subject: String::new(),
                    symptom: false,
                    since: None,
                });
            }
        } else if let (FP::Ok(_), FP::Fail(r)) = (&http.v4, &http.via_proxy)
            && let Some(p) = &s.proxy
        {
            // The mirror: direct works, the proxy every browser is pointed at
            // does not — a stale setting from another network, or a dead proxy.
            findings.push(Finding {
                cause: Cause::HttpBlocked,
                severity: Severity::Degraded,
                confidence: judge(true, false, false),
                summary: "the configured web proxy is not answering — browsers fail while the network is fine".to_string(),
                evidence: vec![
                    format!("via {}: {r} · direct HTTP: ok", p.describe()),
                    "a proxy setting left over from another network is the usual cause".to_string(),
                ],
                subject: "proxy".to_string(),
                symptom: false,
                since: None,
            });
        }
    }

    // --- web targets that answered before and stopped ---
    // A captive portal intercepts every HTTP request, so per-target web
    // failures under one are the portal's story, already ranked first.
    let captive_active = findings.iter().any(|f| f.cause == Cause::CaptivePortal);
    if !captive_active {
        for t in s.targets.iter().filter(|t| !t.discovered) {
            if t.web.status == crate::app::WebStatus::Web
                && t.web.fails >= 2
                && matches!(
                    probe_health(t, anchor_norm, anchor_norm_ms),
                    Health::Good | Health::Warn
                )
            {
                findings.push(Finding {
                    cause: Cause::WebTarget,
                    severity: Severity::Degraded,
                    // Contrast: ping is fine while HTTP is not. Corroboration
                    // would be a second vantage point, which there isn't.
                    confidence: judge(true, false, false),
                    summary: format!("web check to {} unanswered — ping still fine", t.label),
                    evidence: vec![
                        format!(
                            "{} HTTPS HEAD probes in a row unanswered by a target that answered them before",
                            t.web.fails
                        ),
                        format!(
                            "ICMP to {} still healthy ({:.0}% loss) — the web side, not the path",
                            t.addr,
                            t.recent_loss_pct(th::RECENT)
                        ),
                    ],
                    subject: t.label.clone(),
                    symptom: false,
                    since: None,
                });
            }
        }
    }

    // --- bufferbloat (only meaningful under load) ---
    // "Load" is relative to the *WAN*, which is what saturates: the learned
    // speed-test result for this network when there is one. The negotiated
    // link speed is the fallback, and a poor one — a gigabit NIC on a 50 Mb
    // line never looks loaded by that measure.
    let n = s.window_samples().min(60);
    let wan_loaded = baseline.is_some_and(|b| {
        let down_cap = b.down_mbps.map(|m| m * 1e6);
        let up_cap = b.up_mbps.map(|m| m * 1e6);
        down_cap.is_some_and(|c| s.throughput.down_bps * 8.0 > 0.5 * c)
            || up_cap.is_some_and(|c| s.throughput.up_bps * 8.0 > 0.5 * c)
    });
    let link_loaded = s
        .netinfo
        .link_speed_bps
        .is_some_and(|cap| (s.throughput.down_bps + s.throughput.up_bps) * 8.0 > 0.3 * cap as f64);
    let loaded = speedtest_running || wan_loaded || link_loaded;
    if loaded {
        let worst = anchors
            .iter()
            .filter_map(|t| t.bufferbloat_ms(n).map(|b| (b, t.label.clone())))
            .max_by(|a, b| a.0.total_cmp(&b.0));
        if let Some((bloat, label)) = worst
            && bloat >= th::BLOAT_FINDING_MS
        {
            findings.push(Finding {
                cause: Cause::Bufferbloat,
                severity: Severity::Degraded,
                // Contrast: latency up while loaded. Corroboration: the load is
                // certain — a speed test is running, or throughput is measured
                // against this network's own capacity rather than the NIC's.
                confidence: judge(true, speedtest_running || wan_loaded, false),
                summary: format!("bufferbloat: +{bloat:.0}ms latency under load"),
                evidence: vec![
                    format!(
                        "{label}: mean over the last minute is {bloat:.0}ms above the idle floor"
                    ),
                    if speedtest_running {
                        "load: speed test running".to_string()
                    } else if wan_loaded {
                        format!(
                            "load: {:.0}/{:.0} Mb/s against ~{}/{} Mb/s learned here",
                            s.throughput.down_bps * 8.0 / 1e6,
                            s.throughput.up_bps * 8.0 / 1e6,
                            baseline
                                .and_then(|b| b.down_mbps)
                                .map(|m| format!("{m:.0}"))
                                .unwrap_or("?".into()),
                            baseline
                                .and_then(|b| b.up_mbps)
                                .map(|m| format!("{m:.0}"))
                                .unwrap_or("?".into()),
                        )
                    } else {
                        "load: >30% of the negotiated link speed".to_string()
                    },
                ],
                subject: String::new(),
                symptom: false,
                since: None,
            });
        }
    }

    // --- path MTU black hole: big packets vanish, small ones sail through ---
    // Gated on the path actually delivering small packets: the probe reads a
    // timeout as "too big", so on a network dropping a large share of
    // *everything* (plane Wi-Fi at 90% loss) "black hole" is just loss
    // wearing a costume — and it sends the user chasing a firewall that
    // doesn't exist.
    for (p, family) in [(&s.pmtu, ""), (&s.pmtu6, "IPv6 ")] {
        let Some(p) = p else { continue };
        if !p.blackhole || no_link || pmtu_gated_for(s, p).is_some() {
            continue;
        }
        findings.push(Finding {
            cause: Cause::PathMtu,
            severity: Severity::Degraded,
            // Contrast: full-size probes vanish while smaller ones answer.
            // Corroboration: the kernel learned nothing between attempts —
            // the fragmentation-needed message never came.
            confidence: judge(true, !p.pmtud_works, false),
            summary: format!(
                "{family}path MTU black hole — packets over {} bytes vanish silently",
                p.path_mtu.map(|m| m.to_string()).unwrap_or_else(|| "~1200".into())
            ),
            evidence: vec![
                format!(
                    "DF probe to {}: {} answered, {} not — and no fragmentation-needed came back",
                    p.target,
                    p.path_mtu.map(|m| format!("{m} bytes")).unwrap_or_else(|| "nothing".into()),
                    p.iface_mtu.map(|m| format!("{m} bytes")).unwrap_or_else(|| "full size".into()),
                ),
                "symptom: pings and small pages fine, big downloads / uploads / VPNs stall — lower the MTU or fix the firewall dropping ICMP".to_string(),
            ],
            subject: family.trim().to_string(),
            symptom: false,
            since: None,
        });
    }

    // --- system clock: nothing on the network can explain what this breaks ---
    if let Some(off) = s.clock.offset_ms()
        && off.abs() >= th::CLOCK_WARN_MS
    {
        let ntp = s.clock.ntp_offset_ms.is_some();
        // The Date header is a coarse reading from whatever answered the HTTP
        // check; without NTP behind it the claim stays a note.
        let bad = off.abs() >= th::CLOCK_BAD_MS && ntp;
        findings.push(Finding {
            cause: Cause::ClockSkew,
            severity: if bad {
                Severity::Degraded
            } else {
                Severity::Info
            },
            // Contrast: measured against an external reference. Corroboration:
            // NTP is millisecond-precise; the HTTP Date reading is coarse.
            confidence: judge(true, ntp, false),
            summary: if bad {
                format!(
                    "{} — HTTPS certificates will be rejected until it is fixed",
                    crate::collectors::clock::describe_offset(off)
                )
            } else {
                format!(
                    "{} — time-based logins and some TLS checks may fail",
                    crate::collectors::clock::describe_offset(off)
                )
            },
            evidence: vec![
                format!(
                    "offset {:+.1} s against {}",
                    off / 1000.0,
                    if ntp {
                        "an NTP time server"
                    } else {
                        "the HTTP check's Date header (±1 s)"
                    }
                ),
                "ping and DNS cannot see this — browsers show certificate-date errors".to_string(),
            ],
            subject: String::new(),
            symptom: false,
            since: None,
        });
    }

    // --- machine (caveat-class: co-reported, never the sole confident answer) ---
    let v = &s.vitals;
    let cpu_hot = v.cpu_pct >= th::CPU_HOT_PCT;
    let mem_hot = v.mem_pressure_pct >= th::MEM_HOT_PCT;
    // Whole-machine load only: one saturated core is a compile or an encode,
    // not a reason packets are late, and it would read as "machine under
    // load (cpu 36%)" — a note nobody believes.
    let hottest = v.hottest_core().map(|(_, pct)| pct).unwrap_or(0.0);
    let cpu_evidence = || {
        let mut evidence = vec![format!("cpu {:.0}%, hottest core {hottest:.0}%", v.cpu_pct)];
        // Name the culprits: "under load" is a symptom, the process is the
        // answer, and it is what the person will go and close.
        if !v.top_procs.is_empty() {
            let busiest: Vec<String> = v
                .top_procs
                .iter()
                .take(3)
                .map(|p| format!("{} {:.0}%", p.name, p.cpu_pct))
                .collect();
            evidence.push(format!("busiest: {}", busiest.join(", ")));
        }
        evidence
    };
    let mem_evidence = || {
        format!(
            "memory {:.0}% unavailable, swap {} MiB used",
            v.mem_pressure_pct,
            v.swap_used / 1_048_576
        )
    };
    let throttle_evidence =
        || "cpu held back by a thermal or power limit — what is left of it is pegged".to_string();

    // A pegged CPU is the one machine condition that disturbs the network
    // readings themselves: probe timing slips and replies queue, so latency
    // and jitter inflate for reasons the network knows nothing about. On its
    // own that is a note. With the machine also swapping, or the OS holding
    // the clock back, what remains is saturated and every reading above this
    // rung is suspect: one Degraded finding, the three facts as its evidence.
    if cpu_hot && (mem_hot || v.throttled) {
        let mut evidence = cpu_evidence();
        if mem_hot {
            evidence.push(mem_evidence());
        }
        if v.throttled {
            evidence.push(throttle_evidence());
        }
        evidence.push("network readings taken on a saturated machine are unreliable".to_string());
        findings.push(Finding {
            cause: Cause::Machine,
            severity: Severity::Degraded,
            confidence: Confidence::Likely,
            summary: format!("machine saturated (cpu {:.0}%)", v.cpu_pct),
            evidence,
            subject: "machine".to_string(),
            symptom: false,
            since: None,
        });
    } else {
        // Notes, each on its own: a capped CPU can hold a speed test or an
        // encrypted tunnel below line rate, but it does not lose or delay
        // packets, and ordinary traffic rarely notices it. Throttling used
        // to be Degraded by itself, which as the only finding painted the
        // footer amber on a warm laptop (or, on Windows, whenever battery
        // saver was on).
        if v.throttled {
            findings.push(Finding {
                cause: Cause::Machine,
                severity: Severity::Info,
                confidence: Confidence::Likely,
                summary: "cpu held back by the OS".to_string(),
                evidence: vec![
                    "a thermal or power limit — speed tests and encrypted tunnels may run below line rate"
                        .to_string(),
                ],
                subject: "thermal".to_string(),
                symptom: false,
                since: None,
            });
        }
        if cpu_hot {
            findings.push(Finding {
                cause: Cause::Machine,
                severity: Severity::Info,
                confidence: Confidence::Likely,
                summary: format!("machine under load (cpu {:.0}%)", v.cpu_pct),
                evidence: cpu_evidence(),
                subject: "cpu".to_string(),
                symptom: false,
                since: None,
            });
        }
        if mem_hot {
            findings.push(Finding {
                cause: Cause::Machine,
                severity: Severity::Info,
                confidence: Confidence::Likely,
                summary: format!("memory nearly full ({:.0}%)", v.mem_pressure_pct),
                evidence: vec![mem_evidence()],
                subject: "memory".to_string(),
                symptom: false,
                since: None,
            });
        }
    }

    // Drop the loss- and latency-driven findings raised from samples taken
    // under the speed test's own load: the gateway dropping octomon's pings
    // while the test saturates the line is not "gateway losing packets".
    // Bufferbloat stays — it is the honest reading of that interval and names
    // the test as the load — as do the content-based findings (hijack,
    // captive portal, clock), which no amount of load can fake.
    if self_load {
        findings.retain(|f| {
            !matches!(
                f.cause,
                Cause::GatewayLan
                    | Cause::Dns
                    | Cause::LocalDns
                    | Cause::IspHop
                    | Cause::WideInternet
                    | Cause::SingleDestination
                    | Cause::WebTarget
            )
        });
    }

    // --- degraded but usable: ICMP paints an outage while the web works ---
    // Plane, hotel and hotspot networks starve or filter ICMP so hard that
    // the ping-driven rules above read "down" while TCP sails through — the
    // user is browsing over the very link the findings call unreachable. A
    // successful web check (DNS + TCP + TLS, end to end, within the last probe
    // round) is direct contradiction no amount of ICMP *loss* outweighs: fold
    // those alarms into one note-class finding. Note-class is also what lets
    // the baseline learn what normal looks like on such a network at all —
    // Degraded-or-worse vetoes every fold, and a location that is *always*
    // "degraded" by absolute standards would otherwise learn nothing forever.
    //
    // Only loss-driven outage claims fold. A latency-inflation claim is not
    // an outage and a working web check does not refute congestion — the
    // gateway's alarm folds only when its health is loss-Bad; the wide
    // internet and ISP-hop claims are loss-driven by construction.
    let web_ok_ms = match (&s.http.v4, &s.http.v6) {
        (crate::app::FamilyProbe::Ok(ms), _) | (_, crate::app::FamilyProbe::Ok(ms)) => Some(*ms),
        _ => None,
    };
    let demotable = |f: &Finding| {
        f.severity >= Severity::Degraded
            && match f.cause {
                Cause::GatewayLan => gw_health == Health::Bad,
                Cause::IspHop | Cause::WideInternet => true,
                _ => false,
            }
    };
    // An established baseline that says this location is normally clean turns
    // the rule off: at home, loss like this is an incident to report loudly —
    // and to keep out of the learned normal — not weather to soften.
    let normally_clean = baseline.is_some_and(|b| {
        b.anchor_loss_pct.unwrap_or(0.0) < th::LOSS_BAD_PCT
            && b.gateway_loss_pct.unwrap_or(0.0) < th::LOSS_BAD_PCT
    });
    // Every ping unanswered — not most — is a different network from the
    // plane's: ICMP dropped as policy (Azure VMs, locked-down offices), and
    // the loss numbers measure the policy, not the connection. "Degraded but
    // usable" would promise slow pages and stalls the TCP connect series
    // shows no sign of. The ping-driven claims are simply void here: the web
    // check, DNS and the TCP series carry the judgement (the performance
    // grade already reads them), and the ICMP check row names the condition.
    let blackholed = icmp_blackholed(s);
    let mut usable = false;
    if let Some(ms) = web_ok_ms
        && !no_link
        && findings.iter().any(&demotable)
    {
        if blackholed {
            // Every ping unanswered while the web check and the TCP series
            // succeed is never an outage, at home as much as on a plane: the
            // ping-driven claims are void here too. The difference a clean
            // normal makes is that the silence is *new*, so it gets a note
            // instead of nothing — a firewall or a router setting changed,
            // and the user may want to know why their pings stopped.
            findings.retain(|f| !demotable(f));
            if normally_clean {
                findings.push(Finding {
                    cause: Cause::GatewayLan,
                    severity: Severity::Info,
                    confidence: judge(true, true, false),
                    summary: "pings stopped being answered on this network — web and TCP traffic unaffected".to_string(),
                    evidence: vec![
                        format!("web check ok ({ms:.0}ms) — names resolve and pages load over this link"),
                        "every ICMP probe unanswered, the gateway's included; tcp :443 to the anchors fine".to_string(),
                        "this network normally answers pings — something on the path or this machine now drops them".to_string(),
                    ],
                    subject: String::new(),
                    symptom: false,
                    since: None,
                });
            }
        } else if !normally_clean {
            usable = true;
            let mut evidence = vec![format!(
                "web check ok ({ms:.0}ms) — names resolve and pages load over this link"
            )];
            for f in findings.iter().filter(|f| demotable(f)) {
                evidence.push(format!("the ICMP view read: {}", f.summary));
            }
            evidence.push("expect slow pages and stalling calls, not an outage".to_string());
            findings.retain(|f| !demotable(f));
            findings.push(Finding {
                cause: Cause::UsableDegraded,
                severity: Severity::Info,
                // Contrast: ping says down, the web demonstrably works.
                // Corroboration: the web check exercises DNS and TCP end to end.
                confidence: judge(true, true, false),
                summary: "connection degraded but usable — heavy packet loss, web traffic still getting through".to_string(),
                evidence,
                subject: String::new(),
                symptom: false,
                since: None,
            });
        }
    }

    // --- the web is dark but the path is up: a filter, not an outage ---
    // Pings, tcp :443 and the web check all failing read, above, as the
    // internet being unreachable. A reference resolver still answering over
    // UDP 53, or the egress monitor getting a handshake out on any port, is
    // a packet crossing the internet and back — so the outage story is wrong,
    // and what is left is a network that lets some traffic out and not the
    // web. Yellow, in its own words, with the port-by-port evidence.
    let https_down = https_dark(s);
    let web_ok = web_ok_ms.is_some();
    let monitor = s
        .egress_monitor
        .as_ref()
        .filter(|m| m.active && m.has_data());
    let open: Vec<&crate::collectors::egress::MonitorRow> =
        monitor.map(|m| m.open()).unwrap_or_default();
    let mut filtered = false;
    if https_down && !no_link && (web_ok || reference_ok || !open.is_empty()) {
        use crate::app::FamilyProbe as FP;
        filtered = true;
        // The ping- and web-driven outage claims are contradicted; the
        // per-site web failures are this one story told many times.
        findings.retain(|f| {
            !(demotable(f) || matches!(f.cause, Cause::HttpBlocked | Cause::WebTarget))
        });
        let n443 = s
            .targets
            .iter()
            .filter(|t| !t.discovered && t.tcp.window.len() >= th::MIN_SAMPLES)
            .count();
        let mut evidence = vec![format!(
            "tcp :443 to {n443} anchor{}: no handshakes",
            if n443 == 1 { "" } else { "s" }
        )];
        match &s.http.v4 {
            FP::Ok(ms) => evidence.push(format!(
                "the connectivity check is plain HTTP and still answers ({ms:.0}ms) — port 80 is open, port 443 is not"
            )),
            FP::Fail(r) => evidence.push(format!("web check: {r}")),
            _ => {}
        }
        if !with_data.is_empty() && bad.len() == with_data.len() {
            evidence.push("every ping lost as well".to_string());
        } else if fine >= 2 {
            evidence.push(format!(
                "{fine} anchors still answer pings — only the web is filtered"
            ));
        }
        if reference_ok {
            evidence.push(format!(
                "reference DNS {} answers over UDP 53 — the internet path is up",
                reference_name()
            ));
        }
        match monitor {
            Some(m) => {
                for r in &m.rows {
                    evidence.push(format!(
                        "{} {} — {}",
                        r.check.name,
                        r.target(),
                        r.describe()
                    ));
                }
            }
            None if s.egress_monitor.as_ref().is_some_and(|m| m.active) => {
                evidence.push("egress monitor starting — port-by-port results follow".to_string());
            }
            None => {}
        }
        let summary = if let Some(m) = monitor.filter(|_| !open.is_empty()) {
            // Port 80 open with 443 dead is the signature of a filter that
            // only allows what it can inspect; worth its own word.
            let https_only = web_ok
                || open
                    .iter()
                    .any(|r| r.check.port == 80 && r.check.proto == "tcp");
            let blocked = m.blocked();
            format!(
                "{} blocked on this network — {} get{} out{}",
                if https_only { "HTTPS" } else { "web" },
                crate::collectors::egress::Monitor::list(&open),
                if open.len() == 1 { "s" } else { "" },
                if blocked.is_empty() {
                    String::new()
                } else {
                    format!(
                        "; {} blocked",
                        crate::collectors::egress::Monitor::list(&blocked)
                    )
                }
            )
        } else if web_ok {
            "HTTPS blocked on this network — port 80 still answers, port 443 does not".to_string()
        } else {
            format!(
                "web unreachable while the internet path is up — DNS to {} answers",
                reference_name()
            )
        };
        findings.push(Finding {
            cause: Cause::WebFiltered,
            severity: Severity::Degraded,
            // Contrast: the web fails while something else crosses the
            // internet. Corroboration: the monitor has named the ports.
            confidence: judge(true, !open.is_empty() || web_ok, false),
            summary,
            evidence,
            subject: String::new(),
            symptom: false,
            since: None,
        });
    }

    // --- VPN caveat: everything above was measured through the tunnel ---
    if let Some(vendor) = s.netinfo.tunnel_label()
        && findings.iter().any(|f| !f.cause.is_caveat())
    {
        findings.push(Finding {
            cause: Cause::VpnCaveat,
            severity: Severity::Info,
            confidence: Confidence::Weak,
            summary: format!("measurements traverse {vendor} — the tunnel may be the cause"),
            evidence: vec![format!(
                "default route egresses via {}",
                s.netinfo.tunnel_iface
            )],
            subject: String::new(),
            symptom: false,
            since: None,
        });
    }

    // Nothing measured across a link that isn't there means anything: every
    // network finding is then a symptom of the missing link.
    if no_link {
        for f in findings.iter_mut() {
            if f.cause != Cause::NoLink && !f.cause.is_caveat() {
                f.symptom = true;
            }
        }
    }

    rank(&mut findings);
    let rungs = build_rungs(
        s,
        link,
        gw,
        gw_health,
        gw_drops_icmp,
        &with_data,
        &bad,
        fine,
        &own,
        &own_bad,
        self_load,
        anchor_norm,
        usable,
        blackholed,
        filtered,
        https_down,
    );
    let checks = checks(s);
    let performance = performance(s, &with_data);
    Triage {
        rungs,
        checks,
        findings,
        performance,
    }
}

/// The absolute performance read. Medians across anchors, not worst-of: one
/// struggling anchor is that anchor's problem (and already its own finding);
/// the general level of service is the typical path. The overall grade is the
/// worst *component* — high jitter ruins a call no matter how good the loss
/// number looks.
fn performance(s: &AppState, with_data: &[&TargetStat]) -> Option<Performance> {
    let median = |mut v: Vec<f64>| -> Option<f64> {
        (!v.is_empty()).then(|| {
            v.sort_by(f64::total_cmp);
            v[v.len() / 2]
        })
    };
    let grade = |v: f64, steps: [f64; 3]| match v {
        v if v < steps[0] => PerfGrade::Excellent,
        v if v < steps[1] => PerfGrade::Good,
        v if v < steps[2] => PerfGrade::Fair,
        _ => PerfGrade::Poor,
    };

    // On an ICMP-blackholed network the grade would otherwise sit at Poor on
    // 100% loss the analysis itself calls policy: the TCP connect series
    // carries the judgement instead, and the detail says so.
    // And when 443 itself is dark, the TCP series describes the filter, not
    // the path: the egress monitor's rows are the round trips that do.
    let https_down = https_dark(s);
    let via_tcp = icmp_blackholed(s) && !https_down;
    let egress = s
        .egress_monitor
        .as_ref()
        .filter(|m| https_down && m.active && m.has_data());
    let (latencies, jitters, losses): (Vec<f64>, Vec<f64>, Vec<f64>) = if let Some(m) = egress {
        (
            m.rows
                .iter()
                .filter_map(|r| r.series.stats(th::RECENT).mean)
                .collect(),
            m.rows
                .iter()
                .map(|r| r.series.jitter_ms)
                .filter(|j| *j > 0.0)
                .collect(),
            m.rows
                .iter()
                .filter(|r| !r.series.window.is_empty())
                .map(|r| r.series.recent_loss_pct(th::RECENT))
                .collect(),
        )
    } else if via_tcp {
        let anchors: Vec<&TargetStat> = s
            .targets
            .iter()
            .filter(|t| !t.discovered && !t.tcp.history.data.is_empty())
            .collect();
        (
            anchors
                .iter()
                .filter_map(|t| t.tcp.stats(th::RECENT).mean)
                .collect(),
            anchors
                .iter()
                .map(|t| t.tcp.jitter_ms)
                .filter(|j| *j > 0.0)
                .collect(),
            anchors
                .iter()
                .map(|t| t.tcp.recent_loss_pct(th::RECENT))
                .collect(),
        )
    } else {
        (
            with_data
                .iter()
                .filter_map(|t| t.stats(th::RECENT).mean)
                .collect(),
            with_data
                .iter()
                .map(|t| t.jitter_ms)
                .filter(|j| *j > 0.0)
                .collect(),
            with_data
                .iter()
                .map(|t| t.recent_loss_pct(th::RECENT))
                .collect(),
        )
    };
    let latency = median(latencies)?;
    let mut parts: Vec<(String, PerfGrade)> = vec![(
        format!(
            "latency {}{}",
            fmt_ms(Some(latency)),
            if egress.is_some() {
                " (egress)"
            } else if via_tcp {
                " (tcp)"
            } else {
                ""
            }
        ),
        grade(latency, th::PERF_LATENCY_STEPS_MS),
    )];
    // Jitter warms up from zero; before any dispersion is seen it has no vote.
    if let Some(jitter) = median(jitters) {
        parts.push((
            format!("jitter {jitter:.0}ms"),
            grade(jitter, th::PERF_JITTER_STEPS_MS),
        ));
    }
    let loss = median(losses).unwrap_or(0.0);
    parts.push((
        format!("loss {loss:.0}%"),
        grade(loss, th::PERF_LOSS_STEPS_PCT),
    ));
    // Bufferbloat deliberately does NOT vote here: it is measured by a
    // speed test's deliberate saturation, a snapshot of one loaded moment,
    // and letting it pin "poor" under minutes of clean live readings
    // contradicted everything else on screen. The speed-test line and the
    // Bufferbloat finding still report it, with its age.

    let worst = parts.iter().map(|(_, g)| *g).max().expect("parts nonempty");
    let detail = parts
        .iter()
        .map(|(text, g)| {
            // Name the culprits inline; excellent/good readings speak as bare
            // numbers.
            if *g >= PerfGrade::Fair {
                format!("{text} ({})", g.label())
            } else {
                text.clone()
            }
        })
        .collect::<Vec<_>>()
        .join(" · ");
    Some(Performance {
        grade: worst,
        detail,
    })
}

/// The ladder itself: every area, always present, in blame order. Healthy rungs
/// carry their data — "we checked" is the difference between a verdict and an
/// assertion.
#[allow(clippy::too_many_arguments)] // one call site; the args are the one evaluation's facts
fn build_rungs(
    s: &AppState,
    link: LinkState,
    gw: Option<&TargetStat>,
    gw_health: Health,
    gw_drops_icmp: bool,
    with_data: &[&TargetStat],
    bad: &[&TargetStat],
    fine: usize,
    own: &[&TargetStat],
    own_bad: &[&TargetStat],
    self_load: bool,
    anchor_norm: Option<f64>,
    usable: bool,
    blackholed: bool,
    filtered: bool,
    https_down: bool,
) -> Vec<Rung> {
    let mut rungs = Vec::with_capacity(7);
    let anchor_norm_ms = s
        .baseline
        .as_ref()
        .filter(|b| b.established())
        .and_then(|b| b.anchor_ms);
    let health_status = |h: Health| match h {
        Health::NoData => RungStatus::Unknown,
        Health::Good => RungStatus::Ok,
        Health::Warn => RungStatus::Warn,
        Health::Bad => RungStatus::Bad,
    };

    // Machine.
    let v = &s.vitals;
    // One rulebook with the findings: red exactly when the "machine
    // saturated" finding fires (CPU pegged plus swapping or held back), amber
    // when any one condition is a note on its own. A machine that is merely
    // busy, warm or full explains a slow transfer, not a broken connection.
    let cpu_hot = v.cpu_pct >= th::CPU_HOT_PCT;
    let mem_hot = v.mem_pressure_pct >= th::MEM_HOT_PCT;
    let m_status = if cpu_hot && (mem_hot || v.throttled) {
        RungStatus::Bad
    } else if v.throttled || cpu_hot || mem_hot {
        RungStatus::Warn
    } else if v.cores.is_empty() {
        RungStatus::Unknown
    } else {
        RungStatus::Ok
    };
    rungs.push(Rung {
        area: Area::Machine,
        status: m_status,
        detail: if v.cores.is_empty() {
            "no data yet".to_string()
        } else {
            // The measure is unavailable-share; shown as its complement so
            // the label can say what a reader actually asks ("how much
            // memory have I got left?").
            format!(
                "cpu usage {:.0}% · avail memory {:.0}%{}",
                v.cpu_pct,
                (100.0 - v.mem_pressure_pct).clamp(0.0, 100.0),
                if v.throttled { " · cpu held back" } else { "" }
            )
        },
    });

    // Link: first whether there is one at all, then its quality.
    let err_pct = s.link_errors.error_pct();
    let err_detail = err_pct
        .map(|e| format!(" · errors {e:.1}%"))
        .unwrap_or_default();
    let (l_status, l_detail) = match s.netinfo.medium {
        _ if link == LinkState::NoRoute => (
            RungStatus::Bad,
            "not connected — no default route".to_string(),
        ),
        _ if link == LinkState::SelfAssigned => (
            RungStatus::Bad,
            format!(
                "self-assigned {} — no DHCP lease",
                s.netinfo.ipv4.join(", ")
            ),
        ),
        _ if link == LinkState::NoGateway => (
            RungStatus::Bad,
            format!("{} has an address but no gateway", s.netinfo.iface),
        ),
        LinkMedium::WiFi if s.signal.present => {
            let rssi = s.signal.rssi_dbm;
            let err_bad = err_pct.is_some_and(|e| e >= th::WIFI_ERR_BAD_PCT);
            let err_warn = err_pct.is_some_and(|e| e >= th::WIFI_ERR_WARN_PCT);
            let status = if rssi <= th::RSSI_BAD_DBM || err_bad {
                RungStatus::Bad
            } else if rssi <= th::RSSI_WEAK_DBM || err_warn {
                RungStatus::Warn
            } else {
                RungStatus::Ok
            };
            (
                status,
                format!(
                    "Wi-Fi rssi {rssi} dBm · tx {:.0} Mb/s{}{err_detail}",
                    s.signal.tx_rate_mbps,
                    rx_rate_note(s, " · ")
                ),
            )
        }
        m if m.is_wired() => (
            match err_pct {
                Some(e) if e >= th::WIRED_ERR_BAD_PCT => RungStatus::Bad,
                Some(e) if e >= th::WIRED_ERR_WARN_PCT => RungStatus::Warn,
                _ => RungStatus::Ok,
            },
            format!(
                "{}{}{err_detail}",
                m.label(),
                s.netinfo
                    .link_speed_bps
                    .map(|b| format!(" {} Mb", b / 1_000_000))
                    .unwrap_or_default()
            ),
        ),
        LinkMedium::Unknown => (RungStatus::Unknown, "no data yet".to_string()),
        // Wi-Fi with no signal sample yet: not measured is not fine.
        LinkMedium::WiFi => (
            RungStatus::Unknown,
            "Wi-Fi · no signal data yet".to_string(),
        ),
        m => (RungStatus::Ok, m.label().to_string()),
    };
    rungs.push(Rung {
        area: Area::Link,
        status: l_status,
        detail: l_detail,
    });

    // Gateway.
    rungs.push(match gw {
        Some(g) if gw_health != Health::NoData => {
            let st = g.stats(th::RECENT);
            let mut detail = format!(
                "{} · p95 {} · loss {:.0}%",
                g.addr,
                fmt_ms(st.p95),
                g.recent_loss_pct(th::RECENT)
            );
            if let Some(b) = s.baseline.as_ref().filter(|b| b.established()) {
                if let Some(normal) = b.gateway_ms {
                    detail.push_str(&format!(" · ~{normal:.0}ms normal here"));
                }
                // Only worth a word when the norm is itself abnormal — a
                // clean network's ~0% would be noise.
                if let Some(normal) = b.gateway_loss_pct.filter(|n| *n >= th::LOSS_BAD_PCT) {
                    detail.push_str(&format!(" · ~{normal:.0}% loss normal here"));
                }
            }
            // Proven to forward by the clean anchors behind it: a red rung
            // would contradict the note-class finding saying it is fine.
            if gw_drops_icmp {
                detail.push_str(" · drops ICMP, forwards fine");
            }
            let status = if gw_drops_icmp {
                RungStatus::Ok
            } else if (blackholed || filtered) && gw_health == Health::Bad {
                // Nothing on this network answers pings, so "100% loss" is
                // the policy, not the gateway: not measured, which is not
                // the same as fine — and the traffic that does get out
                // proves it forwards.
                detail = if blackholed {
                    format!(
                        "{} · no ICMP answer — blocked on this network · web traffic crosses it",
                        g.addr
                    )
                } else {
                    format!(
                        "{} · no ICMP answer — not measurable here · other traffic crosses it",
                        g.addr
                    )
                };
                RungStatus::Unknown
            } else if usable && gw_health == Health::Bad {
                // The web check proves traffic crosses it; red would say
                // "outage" about a link the user is browsing over.
                detail.push_str(" · web traffic still flows");
                RungStatus::Warn
            } else {
                health_status(gw_health)
            };
            Rung {
                area: Area::Gateway,
                status,
                detail,
            }
        }
        _ => Rung {
            area: Area::Gateway,
            status: RungStatus::Unknown,
            // The routing table usually names the gateway before any probe
            // has an opinion on it — say what is known rather than nothing.
            detail: if s.netinfo.gateway_ip.is_empty() || s.netinfo.gateway_ip == "-" {
                "not discovered yet".to_string()
            } else {
                format!(
                    "{} (from the routing table) — probing…",
                    s.netinfo.gateway_ip
                )
            },
        },
    });

    // DNS (this network's resolvers; the reference is contrast, not a rung).
    let probes: Vec<&crate::app::DnsProbe> = s
        .dns
        .iter()
        .filter(|p| !p.reference && p.recent_len() >= th::DNS_MIN_SAMPLES)
        .collect();
    rungs.push(if probes.is_empty() {
        Rung {
            area: Area::Dns,
            status: RungStatus::Unknown,
            detail: "no data yet".to_string(),
        }
    } else {
        let worst_mean = probes
            .iter()
            .filter_map(|p| p.recent_mean_ms())
            .fold(0.0_f64, f64::max);
        let n_fail = probes
            .iter()
            .filter(|p| p.failing(th::DNS_FAIL_PCT))
            .count();
        let status = if n_fail == probes.len() {
            RungStatus::Bad
        } else if n_fail > 0 || worst_mean > th::DNS_BAD_MS {
            RungStatus::Warn
        } else {
            RungStatus::Ok
        };
        // The LAN's own resolver failing is named as such: it is the one
        // that makes this network's names work, not one resolver of several.
        let local_fail = probes
            .iter()
            .find(|p| p.failing(th::DNS_FAIL_PCT) && s.is_lan_addr(p.server));
        // The references are probed too but are contrast, not the rung:
        // said in a clause, so "3 resolvers" does not read as a miscount
        // to someone who can see five being probed.
        let refs: Vec<&crate::app::DnsProbe> = s
            .dns
            .iter()
            .filter(|p| p.reference && p.recent_len() >= th::DNS_MIN_SAMPLES)
            .collect();
        let refs_up = refs.iter().filter(|r| !r.failing(th::DNS_FAIL_PCT)).count();
        let references = match (refs.len(), refs_up) {
            (0, _) => String::new(),
            (n, up) if up == n => format!(
                " · {n} reference resolver{} answer{}",
                if n == 1 { "" } else { "s" },
                if n == 1 { "s" } else { "" }
            ),
            (n, 0) => format!(
                " · {n} reference resolver{} unreachable",
                if n == 1 { "" } else { "s" }
            ),
            (n, up) => format!(" · {up} of {n} reference resolvers answer"),
        };
        Rung {
            area: Area::Dns,
            status,
            detail: format!(
                "{} resolver{} from this network · worst mean {worst_mean:.0}ms{}{references}",
                probes.len(),
                if probes.len() == 1 { "" } else { "s" },
                match (local_fail, n_fail) {
                    (Some(p), _) if n_fail < probes.len() => format!(
                        " · local resolver {} down — local names won't resolve",
                        p.server
                    ),
                    (_, 0) => String::new(),
                    (_, n) => format!(" · {n} failing"),
                }
            ),
        }
    });

    // ISP path (first hops beyond the gateway): the path monitor when one is
    // running, else the hop rows discovery found at startup and has probed
    // ever since. A hop that answers *nothing* while a later hop — or the far
    // end — still answers is ICMP policy, not loss: the packets demonstrably
    // pass through it. Those hops are counted as silent instead of being
    // allowed to paint the rung red with a loss no one experiences. The v4
    // and v6 paths are graded apart: the rung takes the worse, and the detail
    // leads with v4 and names v6 in a clause, so a v6-only fault reads as
    // one.
    let (path, source) = path_hops(s);
    rungs.push(if source == PathSource::None {
        Rung {
            area: Area::IspPath,
            status: RungStatus::Unknown,
            detail: "no early hop answered discovery — [m] to watch every hop".to_string(),
        }
    } else {
        let v4 = grade_path(&path, false);
        let v6 = grade_path(&path, true);
        // Discovery sees hops 2 to 4 and nothing beyond; say so, and how to
        // see the whole path.
        let via = if source == PathSource::Discovery {
            " · [m] for every hop"
        } else {
            ""
        };
        let (status, detail) = match (v4, v6) {
            (Some(a), Some(b)) => (
                worse(a.status(), b.status()),
                format!("{}{}{via}", a.detail(), b.clause("v6")),
            ),
            (Some(a), None) => (a.status(), format!("{}{via}", a.detail())),
            (None, Some(b)) => (b.status(), format!("v6 {}{via}", b.detail())),
            (None, None) => (
                RungStatus::Unknown,
                "watching the path — no hops answering yet".to_string(),
            ),
        };
        Rung {
            area: Area::IspPath,
            status,
            detail,
        }
    });

    // Internet (anchor consensus).
    rungs.push(if with_data.is_empty() {
        Rung {
            area: Area::Internet,
            status: RungStatus::Unknown,
            detail: "no data yet".to_string(),
        }
    } else if filtered && bad.len() == with_data.len() {
        // Neither pings nor 443 say anything about the path; the egress
        // monitor's rows do, and the finding above has the port-by-port
        // story. Warn, never red: something is getting out. (With pings
        // still answering, the ICMP numbers below are the truth about the
        // path and the web rung carries the 443 story.)
        let detail = match s
            .egress_monitor
            .as_ref()
            .filter(|m| m.active && m.has_data())
        {
            Some(m) => {
                let open = m.open();
                format!(
                    "web blocked · {} of {} egress ports answer{}",
                    open.len(),
                    m.rows.len(),
                    if open.is_empty() {
                        String::new()
                    } else {
                        format!(" ({})", crate::collectors::egress::Monitor::list(&open))
                    }
                )
            }
            None => "web blocked · reference DNS answers · probing other ports".to_string(),
        };
        Rung {
            area: Area::Internet,
            status: RungStatus::Warn,
            detail,
        }
    } else if blackholed {
        // Pings measure nothing here; the TCP connect series to the same
        // anchors does — the same numbers the performance grade reads.
        let tcp: Vec<&TargetStat> = with_data
            .iter()
            .copied()
            .filter(|t| t.tcp.window.len() >= th::MIN_SAMPLES)
            .collect();
        if tcp.is_empty() {
            Rung {
                area: Area::Internet,
                status: RungStatus::Unknown,
                detail: "tcp :443 probes collecting…".to_string(),
            }
        } else {
            let worst_loss = tcp
                .iter()
                .map(|t| t.tcp.recent_loss_pct(th::RECENT))
                .fold(0.0_f64, f64::max);
            let worst_p95 = tcp
                .iter()
                .filter_map(|t| t.tcp.stats(th::RECENT).p95)
                .fold(0.0_f64, f64::max);
            Rung {
                area: Area::Internet,
                status: if loss_grade(worst_loss, None) == RttGrade::Good {
                    RungStatus::Ok
                } else {
                    RungStatus::Warn
                },
                detail: format!(
                    "{} anchor{} · tcp :443 · worst p95 {worst_p95:.0}ms · worst loss {worst_loss:.0}%",
                    tcp.len(),
                    if tcp.len() == 1 { "" } else { "s" }
                ),
            }
        }
    } else {
        let worst_loss = with_data
            .iter()
            .map(|t| t.recent_loss_pct(th::RECENT))
            .fold(0.0_f64, f64::max);
        let worst_p95 = with_data
            .iter()
            .filter_map(|t| t.stats(th::RECENT).p95)
            .fold(0.0_f64, f64::max);
        // Latency counts too: a green check beside "worst p95 504ms" was the
        // rung grading only loss while the table graded the same anchors red.
        let inflated_majority = with_data.len() >= 2
            && with_data
                .iter()
                .filter(|t| inflated_vs(t, anchor_norm_ms))
                .count()
                * 2
                >= with_data.len();
        let status = if bad.len() >= 2 {
            if usable {
                RungStatus::Warn
            } else {
                RungStatus::Bad
            }
        } else if bad.len() == 1
            || loss_grade(worst_loss, anchor_norm) != RttGrade::Good
            || inflated_majority
        {
            RungStatus::Warn
        } else {
            RungStatus::Ok
        };
        let mut detail = format!(
            "{} anchor{} · worst p95 {worst_p95:.0}ms · worst loss {worst_loss:.0}%",
            with_data.len(),
            if with_data.len() == 1 { "" } else { "s" }
        );
        if inflated_majority {
            detail.push_str(" · latency inflated");
        }
        if let Some(normal) = anchor_norm.filter(|n| *n >= th::LOSS_BAD_PCT) {
            detail.push_str(&format!(" · ~{normal:.0}% loss normal here"));
        }
        if usable && bad.len() >= 2 {
            detail.push_str(" · web traffic still flows");
        }
        Rung {
            area: Area::Internet,
            status,
            detail,
        }
    });

    // Web (HTTP layer).
    rungs.push({
        use crate::app::FamilyProbe as FP;
        let describe = |f: &FP, name: &str| match f {
            FP::NotRun => format!("{name} not probed yet"),
            FP::NotApplicable => format!("{name} n/a"),
            FP::Ok(ms) => format!("{name} ok {ms:.0}ms"),
            FP::Captive(_) => format!("{name} CAPTIVE PORTAL"),
            FP::Fail(r) => format!("{name} failed ({r})"),
        };
        let mut status = match (&s.http.v4, &s.http.v6) {
            (FP::Captive(_), _) | (_, FP::Captive(_)) => RungStatus::Bad,
            (FP::Fail(_), FP::Ok(_)) | (FP::Ok(_), FP::Fail(_)) => RungStatus::Warn,
            (FP::Fail(_), _) => RungStatus::Bad,
            (FP::Ok(_), _) => RungStatus::Ok,
            (FP::NotRun, _) => RungStatus::Unknown,
            (FP::NotApplicable, _) => RungStatus::Unknown,
        };
        let mut detail = format!(
            "{} · {}",
            describe(&s.http.v4, "v4"),
            describe(&s.http.v6, "v6")
        );
        if let Some(note) = &s.http.note {
            detail.push_str(&format!(" · {note}"));
        }
        // The check itself is plain HTTP; the web as browsers use it is
        // port 443, and this rung must not read green when that is dead.
        if https_down {
            if status == RungStatus::Ok {
                status = RungStatus::Warn;
            }
            detail.push_str(" · tcp :443: no handshakes to any anchor");
        }
        Rung {
            area: Area::Http,
            status,
            detail,
        }
    });

    // Destinations: the odd ones out while consensus says the connection
    // works — the anchors *and* the user's own targets, which live here and
    // nowhere else in the ladder.
    let n_targets = with_data.len() + own.len();
    // A user's target that never answered a ping on this network is quiet,
    // not down (see the finding): it gets named, never a red rung.
    let silent = |t: &TargetStat| {
        let web_out = t.web.status == crate::app::WebStatus::Web && t.web.fails >= 2;
        t.recv == 0 && !web_out
    };
    rungs.push(if with_data.is_empty() && own.is_empty() {
        Rung {
            area: Area::Destinations,
            status: RungStatus::Unknown,
            detail: "no data yet".to_string(),
        }
    } else if with_data.is_empty() {
        // Anchors still collecting, the user's own targets already judged
        // on their own: no consensus to contrast them with yet.
        Rung {
            area: Area::Destinations,
            status: RungStatus::Unknown,
            detail: "anchors collecting…".to_string(),
        }
    } else {
        // Name a few, count the rest: under a speed test every target reads
        // lossy at once, and a ten-name list is noise where a number tells
        // the story. The load attribution says whose fault the numbers are.
        let list = |names: &[&str]| -> String {
            if names.len() <= 3 {
                names.join(", ")
            } else {
                format!("{} of {} targets", names.len(), n_targets)
            }
        };
        let load = if self_load {
            " — speed-test load, not the network"
        } else {
            ""
        };
        if filtered && bad.len() == with_data.len() {
            Rung {
                area: Area::Destinations,
                status: RungStatus::Warn,
                detail: "pings and tcp :443 lost — see the egress rows".to_string(),
            }
        } else if https_down && !blackholed {
            // Pings reach them; HTTPS does not. "All targets reachable"
            // would be true of ICMP and a lie about the web.
            Rung {
                area: Area::Destinations,
                status: RungStatus::Warn,
                detail: format!(
                    "{} target{} answer pings · none completes a tcp :443 handshake",
                    fine,
                    if fine == 1 { "" } else { "s" }
                ),
            }
        } else if blackholed {
            // The odd ones out are read off the TCP connect series: every
            // ping is lost here by policy, so ICMP cannot single anyone out.
            let measured = with_data
                .iter()
                .chain(own.iter())
                .filter(|t| t.tcp.window.len() >= th::MIN_SAMPLES)
                .count();
            let names: Vec<&str> = with_data
                .iter()
                .chain(own.iter())
                .filter(|t| {
                    t.tcp.window.len() >= th::MIN_SAMPLES
                        && loss_grade(t.tcp.recent_loss_pct(th::RECENT), None) == RttGrade::Bad
                })
                .map(|t| t.label.as_str())
                .collect();
            if measured == 0 {
                Rung {
                    area: Area::Destinations,
                    status: RungStatus::Unknown,
                    detail: "tcp :443 probes collecting…".to_string(),
                }
            } else if names.is_empty() {
                Rung {
                    area: Area::Destinations,
                    status: RungStatus::Ok,
                    detail: "all targets reachable over tcp :443".to_string(),
                }
            } else {
                Rung {
                    area: Area::Destinations,
                    status: RungStatus::Warn,
                    detail: format!("struggling over tcp :443: {}{load}", list(&names)),
                }
            }
        } else if fine >= 2
            && bad.len() * 2 < with_data.len()
            && (!bad.is_empty() || !own_bad.is_empty())
        {
            // The odd ones out against a working consensus: a minority of
            // anchors, and any of the user's own targets. The quiet ones —
            // never a ping answered on this network — are named apart from
            // the struggling ones, and never make the rung red: a host that
            // ignores ICMP is not a destination that went away.
            let (quiet, struggling): (Vec<&TargetStat>, Vec<&TargetStat>) = bad
                .iter()
                .chain(own_bad.iter())
                .copied()
                .partition(|t| silent(t));
            let struggling_names: Vec<&str> = struggling.iter().map(|t| t.label.as_str()).collect();
            let quiet_names: Vec<&str> = quiet.iter().map(|t| t.label.as_str()).collect();
            // Red only for an *anchor* that has gone entirely; loss to one
            // far end while the rest answer is a caution about that place,
            // and a target the user added is a caution at most, whatever it
            // does — the rung colours the connection, not the user's list.
            let any_unreachable = struggling.iter().any(|t| {
                t.recent_loss_pct(th::RECENT) >= th::LOSS_DOWN_PCT
                    && bad.iter().any(|b| b.id == t.id)
            });
            let mut parts = Vec::with_capacity(2);
            if !struggling_names.is_empty() {
                parts.push(format!("struggling: {}{load}", list(&struggling_names)));
            }
            if !quiet_names.is_empty() {
                parts.push(format!("never answered pings: {}", list(&quiet_names)));
            }
            Rung {
                area: Area::Destinations,
                status: if any_unreachable {
                    RungStatus::Bad
                } else {
                    RungStatus::Warn
                },
                detail: parts.join(" · "),
            }
        } else if !bad.is_empty() {
            // Most or all targets failing at once: the cause was judged at the
            // gateway / internet rungs, and there is nothing destination-
            // specific to add — but "all targets reachable" would be a lie.
            let n = bad.len();
            let (status, detail) = if usable {
                (
                    RungStatus::Warn,
                    "pings mostly lost — web traffic still flows".to_string(),
                )
            } else if n == with_data.len() {
                (
                    RungStatus::Bad,
                    "none reachable — cause judged upstream".to_string(),
                )
            } else {
                (
                    RungStatus::Warn,
                    format!("{n} of {} failing — cause judged upstream", with_data.len()),
                )
            };
            Rung {
                area: Area::Destinations,
                status,
                detail,
            }
        } else {
            // Anchors all answering (or still too few to judge anyone
            // against): name whatever is slow or lossy, the user's own
            // targets included.
            let warn: Vec<&str> = with_data
                .iter()
                .chain(own.iter())
                .filter(|t| probe_health(t, anchor_norm, anchor_norm_ms) != Health::Good)
                .map(|t| t.label.as_str())
                .collect();
            if warn.is_empty() {
                Rung {
                    area: Area::Destinations,
                    status: RungStatus::Ok,
                    detail: "all targets reachable".to_string(),
                }
            } else {
                Rung {
                    area: Area::Destinations,
                    status: RungStatus::Warn,
                    detail: format!("reachable · slow or lossy: {}{load}", list(&warn)),
                }
            }
        }
    });

    rungs
}

/// One of the slow or one-shot checks that are not a rung of the ladder but
/// whose result a person wants to see: clock, proxy, path MTU, NAT, DNS
/// honesty, the reference resolver, path discovery, public IP.
#[derive(Clone, Debug)]
pub struct Check {
    pub name: &'static str,
    pub status: RungStatus,
    pub detail: String,
}

/// The startup / background checks and where they stand right now.
pub fn checks(s: &AppState) -> Vec<Check> {
    use crate::app::FamilyProbe as FP;
    let mut out = Vec::new();
    let mut push = |name: &'static str, status: RungStatus, detail: String| {
        out.push(Check {
            name,
            status,
            detail,
        })
    };

    // ICMP blackhole first: it explains every dash and 100% above, and
    // without a line of its own the analysis read "all healthy" while the
    // quality table sat empty — the reader deserves to be told the judgement
    // is running on web and DNS evidence alone.
    if icmp_blackholed(s) {
        push(
            "ICMP",
            RungStatus::Warn,
            // One clause: the overlay is as wide as its widest row, and the
            // healthy line below already says what the judgement rests on.
            "blocked on this network".to_string(),
        );
    }

    // The egress monitor: what it is doing, or what it found. A person
    // should always be able to see that octomon is probing other ports and
    // why — this row is where, once the timeline entry has scrolled away.
    if let Some(m) = &s.egress_monitor {
        let open = m.open();
        let total = m.rows.len();
        let describe = |rows: &[&crate::collectors::egress::MonitorRow]| -> String {
            rows.iter()
                .map(|r| match r.last {
                    crate::collectors::egress::Outcome::Open(ms) => {
                        format!("{} {ms:.0}ms", r.check.name)
                    }
                    _ => r.check.name.clone(),
                })
                .collect::<Vec<_>>()
                .join(", ")
        };
        let blocked: Vec<String> = m.blocked().iter().map(|r| r.check.name.clone()).collect();
        let (status, detail) = if m.active && !m.has_data() {
            (
                RungStatus::Unknown,
                format!(
                    "started {} ago — tcp :443 failing to every anchor · first round in progress",
                    fmt_duration(m.started.elapsed())
                ),
            )
        } else if m.active {
            (
                if open.is_empty() {
                    RungStatus::Warn
                } else {
                    RungStatus::Ok
                },
                format!(
                    "probing every {}s for {} — {} of {total} get out{}{}",
                    crate::collectors::egress::MONITOR_INTERVAL.as_secs(),
                    fmt_duration(m.started.elapsed()),
                    open.len(),
                    if open.is_empty() {
                        String::new()
                    } else {
                        format!(": {}", describe(&open))
                    },
                    if blocked.is_empty() {
                        String::new()
                    } else {
                        format!(" · blocked: {}", blocked.join(", "))
                    }
                ),
            )
        } else {
            (
                RungStatus::Ok,
                format!(
                    "stopped {} ago — the web answers again · last round: {} of {total} got out",
                    fmt_duration(m.stopped.map(|t| t.elapsed()).unwrap_or_default()),
                    open.len()
                ),
            )
        };
        push("egress", status, detail);
    }

    // Path discovery + public IP.
    let hops = s.targets.iter().filter(|t| t.is_path_hop()).count();
    let gw = s.targets.iter().any(|t| t.hop_ttl() == Some(1));
    push(
        "discovery",
        if gw {
            RungStatus::Ok
        } else {
            RungStatus::Unknown
        },
        if gw && hops == 0 {
            // The walk got nothing but the routing table named the gateway:
            // normal on phone hotspots and CGNAT, worth saying so.
            "gateway from the routing table · no hops answered the walk (normal on hotspots)"
                .to_string()
        } else if gw {
            format!(
                "gateway + {hops} hop{} traced",
                if hops == 1 { "" } else { "s" }
            )
        } else {
            "gateway not found yet".to_string()
        },
    );
    // The edge's view, when the /edge check has answered: an independent,
    // ICMP-free vantage — the far end measured *us*.
    if let Some(e) = &s.edge {
        // One glance's worth: the PoP, the ISP, the far end's RTT. City,
        // country and protocol details live in the Network panel's data,
        // not here.
        let mut detail = e.colo_label();
        if let Some(op) = s.edge_operator() {
            detail.push_str(&format!(" · {op}"));
        }
        if let Some(r) = e.tcp_rtt_ms {
            detail.push_str(&format!(" · edge rtt {r:.0}ms"));
        }
        // The v6 route's own answer: a different PoP or a longer rtt over v6
        // is exactly the kind of thing a person would never otherwise see.
        if let Some(e6) = &s.edge6 {
            detail.push_str(&format!(" · over v6: {}", e6.colo_label()));
            if let Some(r) = e6.tcp_rtt_ms {
                detail.push_str(&format!(" {r:.0}ms"));
            }
        }
        // A public IP that disagrees with the edge's is worth a word: two
        // egress paths (a proxy for HTTP, a different route for the probe).
        let public_seen = s
            .targets
            .iter()
            .find(|t| t.discovered && t.label.contains("public") && t.addr.is_ipv4())
            .map(|t| t.addr.to_string());
        let mismatch = public_seen.is_some_and(|p| !e.ip.is_empty() && p != e.ip);
        if mismatch {
            detail.push_str(&format!(" · saw us as {} (≠ public IP)", e.ip));
        }
        push(
            "edge",
            if mismatch {
                RungStatus::Warn
            } else {
                RungStatus::Ok
            },
            detail,
        );
    }
    let public = s
        .targets
        .iter()
        .find(|t| t.discovered && t.label.contains("public") && t.addr.is_ipv4());
    let public6 = s
        .public_ipv6
        .map(|a| format!(" · v6 {a}"))
        .unwrap_or_default();
    push(
        "public IP",
        if public.is_some() {
            RungStatus::Ok
        } else {
            RungStatus::Unknown
        },
        match (public, &s.public_ip_error) {
            (Some(t), _) => format!("{}{public6}", t.addr),
            (None, Some(e)) => format!("not discovered — {e}{public6}"),
            (None, None) => format!("not discovered yet{public6}"),
        },
    );
    // NAT.
    match s.nat_kind() {
        Some((kind, via)) => push(
            "nat",
            RungStatus::Warn,
            format!("{} — hop 2 is {via} · {}", kind.label(), kind.advice()),
        ),
        None if gw && hops > 0 => push("nat", RungStatus::Ok, "ordinary NAT at the gateway".into()),
        None => push("nat", RungStatus::Unknown, "path not known yet".into()),
    }
    // Clock.
    match (s.clock.offset_ms(), &s.clock.ntp_error, s.clock.checked) {
        (Some(off), _, _) => {
            let status = if off.abs() >= th::CLOCK_BAD_MS {
                RungStatus::Bad
            } else if off.abs() >= th::CLOCK_WARN_MS {
                RungStatus::Warn
            } else {
                RungStatus::Ok
            };
            push(
                "clock",
                status,
                format!("offset {:+.0} ms via {}", off, s.clock.source()),
            );
        }
        (None, Some(e), _) => push(
            "clock",
            RungStatus::Unknown,
            format!("ntp failed ({e}); waiting for an http date"),
        ),
        (None, None, _) => push("clock", RungStatus::Unknown, "not checked yet".into()),
    }
    // Proxy.
    match &s.proxy {
        Some(p) => push(
            "proxy",
            match &s.http.via_proxy {
                FP::Fail(_) => RungStatus::Bad,
                _ => RungStatus::Warn,
            },
            format!(
                "{}{}",
                p.describe(),
                match &s.http.via_proxy {
                    FP::Ok(ms) => format!(" · web via proxy ok {ms:.0}ms"),
                    FP::Fail(r) => format!(" · web via proxy FAILED ({r})"),
                    _ => String::new(),
                }
            ),
        ),
        None => push("proxy", RungStatus::Ok, "none configured".into()),
    }
    // Path MTU. A black-hole reading taken while the path drops most packets
    // is loss, not MTU — present it as unmeasurable, not as an alarm.
    // One row per family; the v6 row only once there is something to say.
    for (name, result, error) in [
        ("path MTU", &s.pmtu, &s.pmtu_error),
        ("path MTU v6", &s.pmtu6, &s.pmtu6_error),
    ] {
        if name.ends_with("v6") && result.is_none() && error.is_none() {
            continue;
        }
        match (result, error) {
            (Some(p), _) if pmtu_gated_for(s, p).is_some() => push(
                name,
                RungStatus::Unknown,
                format!("not judged — {}", pmtu_gated_for(s, p).unwrap_or_default()),
            ),
            // Silence at every size is not a size problem: the probe speaks
            // QUIC on UDP 443, and a network filtering that port answers
            // none of it (found in the field behind a 443 block).
            (Some(p), _) if p.path_mtu.is_none() && !p.blackhole => push(
                name,
                RungStatus::Unknown,
                format!(
                    "not judged — nothing answered at any size; UDP 443 to {} may be filtered here",
                    p.target
                ),
            ),
            (Some(p), _) => push(
                name,
                if p.blackhole {
                    RungStatus::Bad
                } else if p.path_mtu.zip(p.iface_mtu).is_some_and(|(a, b)| a < b) {
                    RungStatus::Warn
                } else {
                    RungStatus::Ok
                },
                crate::collectors::pmtu::describe(p),
            ),
            (None, Some(e)) => push(name, RungStatus::Unknown, format!("not measured — {e}")),
            (None, None) => push(name, RungStatus::Unknown, "not measured yet".into()),
        }
    }
    // DNS honesty + reference.
    let judged: Vec<&crate::app::DnsProbe> = s.dns.iter().filter(|p| p.hijack.is_some()).collect();
    if judged.is_empty() {
        push("DNS honesty", RungStatus::Unknown, "not checked yet".into());
    } else {
        let bad: Vec<String> = judged
            .iter()
            .filter(|p| p.hijack == Some(true))
            .map(|p| p.server.to_string())
            .collect();
        if bad.is_empty() {
            push(
                "DNS honesty",
                RungStatus::Ok,
                format!(
                    "{} resolver{} say \"no such name\" honestly — none redirect typos",
                    judged.len(),
                    if judged.len() == 1 { "" } else { "s" }
                ),
            );
        } else {
            push(
                "DNS honesty",
                RungStatus::Bad,
                format!("{} redirect non-existent names", bad.join(", ")),
            );
        }
    }
    // One row for all the references: any answering is the good news, all
    // failing is the filter, and each is named with its own reading.
    let refs: Vec<&crate::app::DnsProbe> = s.dns.iter().filter(|p| p.reference).collect();
    if !refs.is_empty() {
        let judged: Vec<&&crate::app::DnsProbe> = refs
            .iter()
            .filter(|r| r.recent_len() >= th::DNS_MIN_SAMPLES)
            .collect();
        let status = if judged.is_empty() {
            RungStatus::Unknown
        } else if judged.iter().any(|r| !r.failing(th::DNS_FAIL_PCT)) {
            RungStatus::Ok
        } else {
            RungStatus::Warn
        };
        let mut detail = refs
            .iter()
            .map(|r| {
                if r.recent_len() < th::DNS_MIN_SAMPLES {
                    format!("{} probing", r.server)
                } else if r.failing(th::DNS_FAIL_PCT) {
                    format!("{} unreachable ({})", r.server, r.status)
                } else {
                    format!("{} answers ({})", r.server, fmt_ms(r.recent_mean_ms()))
                }
            })
            .collect::<Vec<_>>()
            .join(" · ");
        if status == RungStatus::Warn {
            detail.push_str(" — outside DNS filtered here");
        }
        push("reference DNS", status, detail);
    }
    // IPv6: configured on this link, and carried by the route? Judged on
    // the anchors' v6 twins, with the web check over v6 beside them.
    {
        let twins: Vec<&TargetStat> = s.targets.iter().filter(|t| t.is_v6_anchor()).collect();
        let judged: Vec<&&TargetStat> = twins
            .iter()
            .filter(|t| t.window.len() >= th::MIN_SAMPLES)
            .collect();
        let up = judged
            .iter()
            .filter(|t| t.recent_loss_pct(th::RECENT) < th::LOSS_DOWN_PCT)
            .count();
        let web = match &s.http.v6 {
            FP::Ok(ms) => format!(" · web v6 ok {ms:.0}ms"),
            FP::Fail(r) => format!(" · web v6 failed ({r})"),
            _ => String::new(),
        };
        let plural = |n: usize| if n == 1 { "" } else { "s" };
        let (status, detail) = if !crate::collectors::http::has_global_v6(&s.netinfo.ipv6) {
            (
                RungStatus::Ok,
                "no global IPv6 address on this link — v4 only".to_string(),
            )
        } else if judged.is_empty() {
            (
                RungStatus::Unknown,
                "global address on this link · pinging the anchors over v6…".to_string(),
            )
        } else if up == judged.len() {
            (
                RungStatus::Ok,
                format!(
                    "works end to end — {up} anchor{} answer{} over v6{web}",
                    plural(up),
                    if up == 1 { "s" } else { "" }
                ),
            )
        } else if up == 0 && matches!(s.http.v6, FP::Ok(_)) {
            (
                RungStatus::Warn,
                format!(
                    "pings over v6 unanswered but the web works over v6 — ICMPv6 filtered{web}"
                ),
            )
        } else if up == 0 {
            (
                RungStatus::Bad,
                format!(
                    "address but no route — none of {} v6 anchor{} answer{web}",
                    judged.len(),
                    plural(judged.len())
                ),
            )
        } else {
            (
                RungStatus::Warn,
                format!("{up} of {} v6 anchors answer{web}", judged.len()),
            )
        };
        // The router's own answer, when discovery could reach it.
        let mut detail = detail;
        if let Some(g) = s
            .targets
            .iter()
            .find(|t| t.is_v6_gateway() && t.window.len() >= th::MIN_SAMPLES)
        {
            if g.recent_loss_pct(th::RECENT) < th::LOSS_DOWN_PCT {
                detail.push_str(&format!(
                    " · router {} answers ({})",
                    g.addr,
                    fmt_ms(g.stats(th::RECENT).mean)
                ));
            } else {
                detail.push_str(&format!(" · router {} unanswered", g.addr));
            }
        }
        push("IPv6", status, detail);
    }
    out
}

/// A finding raise or clear, for the event timeline.
#[derive(Clone, Debug)]
pub struct Transition {
    pub raised: bool,
    pub finding: Finding,
    /// How long the finding was active — set on clears.
    pub after: Option<Duration>,
    /// What else had just changed when this raised — see [`onset_context`].
    pub onset: Option<String>,
}

#[derive(Clone)]
struct Track {
    hits: VecDeque<bool>,
    active: Option<Active>,
    /// A clear waiting out the flap grace: (when it cleared, the finding as
    /// it last stood, when it originally raised).
    cleared: Option<(Instant, Finding, Instant)>,
}

#[derive(Clone)]
struct Active {
    since: Instant,
    quiet: u32,
    last: Finding,
    /// What else had changed in the seconds before this raised, captured once
    /// at onset — the state it describes is long gone by the time anyone
    /// reads the finding.
    onset: Option<String>,
}

/// Hysteresis over [`evaluate`]'s raw findings, keyed by `(cause, subject)`:
/// raise on ≥4 of the last 6 ticks, clear after 8 consecutive quiet ticks.
/// Severity/confidence/evidence of an active finding update live.
#[derive(Clone, Default)]
pub struct VerdictState {
    pub current: Verdict,
    /// Latest full ladder, for the triage overlay.
    pub triage: Triage,
    tracker: HashMap<(Cause, String), Track>,
}

impl VerdictState {
    /// Fold one tick's evaluation in; returns raise/clear transitions.
    ///
    /// `context` is what else changed in the last minute ([`onset_context`]),
    /// stamped onto whatever raises this tick.
    pub fn ingest(
        &mut self,
        triage: Triage,
        insufficient: Option<String>,
        now: Instant,
        context: Option<String>,
    ) -> Vec<Transition> {
        let mut present: HashMap<(Cause, String), Finding> = triage
            .findings
            .iter()
            .map(|f| ((f.cause, f.subject.clone()), f.clone()))
            .collect();
        for key in present.keys() {
            self.tracker.entry(key.clone()).or_insert_with(|| Track {
                hits: VecDeque::with_capacity(th::RAISE_WINDOW),
                active: None,
                cleared: None,
            });
        }

        let mut transitions = Vec::new();
        self.tracker.retain(|key, tr| {
            let hit = present.remove(key);
            if tr.hits.len() == th::RAISE_WINDOW {
                tr.hits.pop_front();
            }
            tr.hits.push_back(hit.is_some());

            match (&mut tr.active, hit) {
                (Some(active), Some(f)) => {
                    active.quiet = 0;
                    // A finding getting *worse* while active (degraded → down)
                    // is worth a timeline entry of its own — otherwise the
                    // escalation to "gateway unresponsive (100%)" never shows,
                    // only the initial partial-loss raise.
                    if f.severity > active.last.severity {
                        transitions.push(Transition {
                            raised: true,
                            finding: f.clone(),
                            after: None,
                            // An escalation belongs to the episode that is
                            // already running: what changed then, not now.
                            onset: active.onset.clone(),
                        });
                    }
                    active.last = f;
                }
                (Some(active), None) => {
                    active.quiet += 1;
                    if active.quiet >= th::CLEAR_TICKS {
                        // Off the footer now; onto the timeline only once the
                        // grace has passed without it coming back.
                        tr.cleared = Some((now, active.last.clone(), active.since));
                        tr.active = None;
                    }
                }
                (None, Some(f)) => {
                    let hits = tr.hits.iter().filter(|h| **h).count();
                    if hits >= th::RAISE_HITS {
                        // Back within the grace: the same episode, resumed —
                        // no new raise entry, and the original start stands.
                        let resumed = tr.cleared.take().and_then(|(at, _, since)| {
                            (now.duration_since(at).as_secs() < th::FLAP_GRACE_SECS)
                                .then_some(since)
                        });
                        if resumed.is_none() {
                            transitions.push(Transition {
                                raised: true,
                                finding: f.clone(),
                                after: None,
                                onset: context.clone(),
                            });
                        }
                        tr.active = Some(Active {
                            since: resumed.unwrap_or(now),
                            quiet: 0,
                            last: f,
                            onset: context.clone(),
                        });
                    }
                }
                (None, None) => {}
            }
            // A held clear whose grace has run out is final: say so, with the
            // duration up to when it actually cleared.
            if tr.active.is_none()
                && let Some((at, _, _)) = tr.cleared
                && now.duration_since(at).as_secs() >= th::FLAP_GRACE_SECS
            {
                let (at, mut finding, since) = tr.cleared.take().unwrap();
                finding.since = Some(since);
                transitions.push(Transition {
                    raised: false,
                    finding,
                    after: Some(at.duration_since(since)),
                    onset: None,
                });
            }
            tr.active.is_some() || tr.cleared.is_some() || tr.hits.iter().any(|h| *h)
        });

        let mut active: Vec<Finding> = self
            .tracker
            .values()
            .filter_map(|t| {
                t.active.as_ref().map(|a| {
                    let mut f = a.last.clone();
                    f.since = Some(a.since);
                    // Carried as evidence rather than as a field of its own,
                    // so every surface that already shows a finding's
                    // evidence — the [y] overlay, the doctor report — shows
                    // what it started after without knowing about onsets.
                    if let Some(onset) = &a.onset {
                        f.evidence.push(format!("started {onset}"));
                    }
                    f
                })
            })
            .collect();
        rank(&mut active);

        self.current = match insufficient {
            Some(reason) => Verdict::Insufficient(reason),
            None if active.is_empty() => Verdict::Healthy,
            None => Verdict::Problems(active),
        };
        self.triage = triage;
        transitions
    }
}

/// The triage ladder + findings as plain text — doctor mode's `== VERDICT ==`
/// section, the same shape as the [y] overlay so TUI and doctor can never
/// disagree.
pub fn render_text(triage: &Triage, insufficient: Option<&str>) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    let _ = writeln!(out, "== ANALYSIS ==");
    let glyph_of = |st: RungStatus| match st {
        RungStatus::Ok => "✓",
        RungStatus::Warn => "~",
        RungStatus::Bad => "✗",
        RungStatus::Unknown => "?",
    };
    for r in &triage.rungs {
        let _ = writeln!(
            out,
            "  {} {:<15} {}",
            glyph_of(r.status),
            r.area.label(),
            r.detail
        );
    }
    if !triage.checks.is_empty() {
        let _ = writeln!(out, "  checks:");
        for c in &triage.checks {
            let _ = writeln!(out, "  {} {:<15} {}", glyph_of(c.status), c.name, c.detail);
        }
    }
    if let Some(p) = &triage.performance {
        let _ = writeln!(
            out,
            "  · {:<15} {} — {}",
            "performance",
            p.grade.label(),
            p.detail
        );
    }
    let _ = writeln!(out);
    if let Some(reason) = insufficient {
        let _ = writeln!(out, "  {reason}");
    } else if triage.findings.is_empty() {
        let _ = writeln!(out, "  no findings — connection looks healthy");
    } else {
        for f in &triage.findings {
            let _ = writeln!(
                out,
                "  ▲ {}{}",
                f.summary,
                if f.symptom {
                    "  (symptom of the above)"
                } else {
                    ""
                }
            );
            for e in &f.evidence {
                let _ = writeln!(out, "      {e}");
            }
        }
    }
    out
}

/// Script-friendly exit code: 0 healthy · 1 anything ≥ Degraded (severity, not
/// confidence, drives it) · 3 could not measure. 2 is deliberately skipped —
/// clap and the bad-target path already exit 2 for usage errors, and scripts
/// must be able to tell "bad invocation" from "network is down".
pub fn exit_code(triage: &Triage, insufficient: bool) -> i32 {
    if insufficient {
        return 3;
    }
    if triage
        .findings
        .iter()
        .any(|f| f.severity >= Severity::Degraded)
    {
        1
    } else {
        0
    }
}

/// Disk work decided under the lock, executed off it.
enum BaselineIo {
    None,
    /// The network changed: load (or create) its baseline.
    Load {
        key: String,
        label: String,
    },
    /// A healthy minute was folded in: persist. Boxed: the baseline dwarfs
    /// the other variants, and this enum is moved around every tick.
    Save {
        key: String,
        baseline: Box<crate::baseline::Baseline>,
    },
}

/// Collector task: re-evaluate every sample interval, writing the verdict and
/// triage ladder back into shared state. Finding raises and clears land on the
/// event timeline — this is where "loss spike started / ended" comes from.
/// Also owns the baseline lifecycle: it already wakes every second and knows
/// whether the verdict is Healthy, which is the anti-poisoning gate.
/// How far back a change is still worth naming as the setting a finding
/// raised in. Past this it is coincidence, not context.
const ONSET_WINDOW_SECS: i64 = 60;

/// What else had just changed when a finding raised — the fact a person would
/// otherwise have to reconstruct by reading the Network history against the
/// timeline.
///
/// Strictly correlation, and worded as such: "3s after the roam" says *when*
/// it started, never that the roam caused it. The attachment change is the
/// strongest such fact octomon holds (it is timestamped, objective, and
/// usually the answer); a speed test in flight is the other, because it is
/// octomon's own traffic making the connection look worse.
pub fn onset_context(s: &AppState) -> Option<String> {
    use crate::app::NetChangeKind as K;
    // Sentence forms rather than the history's column labels: this clause is
    // read inside a line, not down a table. `LocationKnown` is absent on
    // purpose — recognising which network this is happens seconds after every
    // start and is octomon noticing something, not the network doing
    // anything; naming it would put "8s after location" under half the
    // findings a session ever raises.
    let phrase = |kind: K| match kind {
        K::IfaceUp => Some("an interface came up"),
        K::IfaceDown => Some("an interface went down"),
        K::NetworkChanged => Some("the network changed"),
        K::LinkLost => Some("the link dropped"),
        K::LinkRestored => Some("the link came back"),
        K::WifiJoined => Some("joining a different Wi-Fi network"),
        K::WifiRoamed => Some("a Wi-Fi roam"),
        K::AddressChanged => Some("an address change"),
        K::VpnUp => Some("the VPN came up"),
        K::VpnDown => Some("the VPN went down"),
        K::LocationKnown => None,
    };
    let now = chrono::Utc::now().timestamp();
    if let Some((change, phrase)) = s
        .net_history
        .iter()
        .rev()
        .filter(|c| c.at <= now && now - c.at <= ONSET_WINDOW_SECS)
        .find_map(|c| phrase(c.kind).map(|p| (c, p)))
    {
        let ago = now - change.at;
        return Some(if ago <= 1 {
            format!("just after {phrase}")
        } else {
            format!("{ago}s after {phrase}")
        });
    }
    // A container starting is a change in who can be using the link, and
    // a finding that raises seconds later is likely about it.
    if let Some(e) = s
        .events
        .iter()
        .rev()
        .filter(|e| e.category == crate::app::EventCategory::Container)
        .find(|e| e.at <= now && now - e.at <= ONSET_WINDOW_SECS)
    {
        // The event text is "name (runtime) started"; the timeline supplies
        // the word "container" as its category label, this clause says it.
        let ago = now - e.at;
        return Some(if ago <= 1 {
            format!("just after container {}", e.message)
        } else {
            format!("{ago}s after container {}", e.message)
        });
    }
    matches!(s.speedtest.status, crate::app::SpeedStatus::Running)
        .then(|| "during a speed test".to_string())
}

/// One tick of the verdict as a session-strip cell. Deliberately coarser than
/// the footer: notes (a busy CPU, a weak-but-working radio) are not the
/// connection failing and stay green, while "degraded but usable" — note-class
/// for the baseline's purposes, but the connection's real state — is the
/// yellow its headline already is.
pub fn session_state(v: &Verdict) -> crate::session::SessionState {
    use crate::session::SessionState as S;
    match v {
        Verdict::Insufficient(_) => S::Unknown,
        Verdict::Healthy => S::Healthy,
        Verdict::Problems(findings) => match findings.first() {
            None => S::Healthy,
            Some(top) if top.cause == Cause::UsableDegraded => S::Degraded,
            Some(top) => match top.severity {
                Severity::Info => S::Healthy,
                Severity::Degraded => S::Degraded,
                Severity::Down => S::Down,
            },
        },
    }
}

pub async fn run(state: std::sync::Arc<parking_lot::Mutex<AppState>>, cfg: crate::config::Config) {
    let mut tick = tokio::time::interval(cfg.sample_interval());
    let sinks = cfg.alert.sinks();
    // Consecutive fully-healthy ticks; a fold happens each time this hits 60.
    let mut healthy_run: u32 = 0;
    // Which folded fields suspect seconds in the current healthy run have
    // tainted (see baseline_step): a tainted minute folds those fields blank.
    let mut taint = FoldTaint::default();
    let mut last_speed_total: Option<usize> = None;
    loop {
        tick.tick().await;
        let now = Instant::now();

        let mut episodes: Vec<crate::history::Episode> = Vec::new();
        let net_changes: Vec<crate::app::NetChange>;
        let io = {
            let mut s = state.lock();
            let triage = evaluate(&s);
            let insufficient = insufficient_reason(&s);
            let network = s.baseline_key.clone();
            let context = onset_context(&s);
            let transitions = s.verdict.ingest(triage, insufficient, now, context);
            for t in &transitions {
                let (severity, message) = if t.raised {
                    // "▲ latency degraded · 3s after wifi roam" — the timeline
                    // entry carries the setting, so reading it back later does
                    // not mean cross-referencing the network history by eye.
                    let mut m = format!("▲ {}", t.finding.summary);
                    if let Some(onset) = &t.onset {
                        m.push_str(&format!(" · {onset}"));
                    }
                    (t.finding.severity, m)
                } else {
                    // Clears are good news: Info regardless of how bad it was.
                    let after = t.after.unwrap_or_default();
                    // A finished Degraded-or-worse episode goes to the
                    // per-network history — the "is it always like this at
                    // 9pm" record.
                    let started_at = chrono::Utc::now().timestamp() - after.as_secs() as i64;
                    if let Some(ep) = crate::history::episode_from(
                        network.as_deref(),
                        t.finding.cause,
                        t.finding.severity,
                        &t.finding.summary,
                        started_at,
                        after,
                    ) {
                        s.history.push(ep.clone());
                        episodes.push(ep);
                    }
                    (
                        Severity::Info,
                        format!(
                            "✓ {} — ended after {}",
                            t.finding.summary,
                            fmt_duration(after)
                        ),
                    )
                };
                s.push_event(severity, crate::app::EventCategory::Analysis, message);
            }

            // One cell of the session strip per tick, from the settled
            // verdict — the same judgement the footer states, kept.
            let state = session_state(&s.verdict.current);
            // What made this second yellow or red, kept with it: the bar is
            // the only place that knows, because a stretch of colour usually
            // holds no timeline entries at all — the finding raised before it
            // and cleared after it.
            let mark = match &s.verdict.current {
                Verdict::Problems(f) if state > crate::session::SessionState::Healthy => {
                    f.first().map(|top| crate::session::Mark {
                        since: chrono::Utc::now().timestamp()
                            - top.since.map_or(0, |t| t.elapsed().as_secs() as i64),
                        summary: top.summary.as_str().into(),
                    })
                }
                _ => None,
            };
            s.session.record(state, mark);

            // Alerts leave with the location's name where there is one: "on
            // Home" is the difference between a notification you can act on
            // and one you have to come back to the screen to interpret.
            if sinks.is_active() {
                let where_ = Some(
                    s.baseline
                        .as_ref()
                        .map(|b| b.display_name().to_string())
                        .unwrap_or_else(|| s.netinfo.medium.label().to_string()),
                );
                for t in &transitions {
                    crate::alert::dispatch(
                        &sinks,
                        crate::alert::Alert::from_transition(t, where_.clone()),
                    );
                }
            }

            net_changes = std::mem::take(&mut s.net_history_unsaved);

            baseline_step(&mut s, &mut healthy_run, &mut taint, &mut last_speed_total)
        };

        if !episodes.is_empty() {
            let _ = tokio::task::spawn_blocking(move || {
                for ep in &episodes {
                    crate::history::append(ep);
                }
            })
            .await;
        }
        // Network changes persist too — the history pane spans sessions.
        if !net_changes.is_empty() {
            let _ =
                tokio::task::spawn_blocking(move || crate::store::append_net_changes(&net_changes))
                    .await;
        }

        // File I/O strictly off the lock.
        match io {
            BaselineIo::None => {}
            BaselineIo::Load { key, label } => {
                let loaded = tokio::task::spawn_blocking({
                    let key = key.clone();
                    move || {
                        let mut b = crate::baseline::load_one(&key);
                        // Stamp the visit and write it back, so recency
                        // ordering survives visits that never reach a
                        // healthy minute (which is when folds would save).
                        if let Ok(Some(b)) = b.as_mut() {
                            b.last_seen = Some(chrono::Utc::now().timestamp());
                            crate::baseline::save_one(&key, b);
                        }
                        b
                    }
                })
                .await
                .unwrap_or_else(|e| Err(std::io::Error::other(e)));
                let mut s = state.lock();
                // The network may have moved again while we read the file.
                if crate::baseline::fingerprint(&s.netinfo).map(|f| f.0) == Some(key.clone()) {
                    // A read that failed is not a new network: learn this
                    // visit in memory, but never save it over what the file
                    // may still hold for it.
                    s.baseline_unsaved = loaded.is_err();
                    let loaded = match loaded {
                        Ok(b) => b,
                        Err(e) => {
                            // Name the file, and the likeliest cause: a file an
                            // earlier `sudo octomon` left root-owned. The
                            // startup notice names the fix when that is so
                            // (store::root_owned_leftovers); this line points
                            // at it.
                            let file = crate::baseline::file_name();
                            let message = format!(
                                "couldn't read {file} ({e}) — learning this network for this session only; if an earlier run was under sudo, the startup notice has the command that gives the file back"
                            );
                            crate::errlog::log("baseline", &message);
                            s.notice_event(
                                Severity::Degraded,
                                crate::app::EventCategory::Logging,
                                message,
                            );
                            None
                        }
                    };
                    // A stored baseline means this is a location we have been
                    // to before: say so, by name, in the histories — the
                    // network-changed entry preceding this fired before the
                    // identity was recognisable (and the SSID may be hidden).
                    if let Some(b) = &loaded {
                        let message = if b.established() {
                            format!(
                                "known location → {} — judging against its learned normal",
                                b.display_name()
                            )
                        } else {
                            format!("known location → {}", b.display_name())
                        };
                        s.push_event(
                            Severity::Info,
                            crate::app::EventCategory::Network,
                            message.clone(),
                        );
                        let detail = vec![format!(
                            "seen before · {} healthy minute{} learned{}",
                            b.samples,
                            if b.samples == 1 { "" } else { "s" },
                            if b.medium.is_empty() {
                                String::new()
                            } else {
                                format!(" · {}", b.medium)
                            }
                        )];
                        let iface = s.netinfo.iface.clone();
                        s.push_net_change(
                            crate::app::NetChangeKind::LocationKnown,
                            iface,
                            message,
                            detail,
                        );
                    }
                    s.baseline = Some(loaded.unwrap_or(crate::baseline::Baseline {
                        label,
                        last_seen: Some(chrono::Utc::now().timestamp()),
                        ..Default::default()
                    }));
                    s.baseline_key = Some(key);
                }
            }
            BaselineIo::Save { key, baseline } => {
                // Only the one process holding the learner lock writes what
                // it learns; the others watch (see `baseline::save_learned`).
                let _ = tokio::task::spawn_blocking(move || {
                    crate::baseline::save_learned(&key, &baseline)
                })
                .await;
            }
        }
    }
}

/// One tick of baseline bookkeeping. Decides what disk work is needed; does
/// none of it here (the caller holds the state lock).
/// A finding whose only skewed measurements are round trips: bufferbloat and
/// the gateway/access-link *inflation* claims. Loss-flavoured gateway claims
/// ("unresponsive", "losing packets") are not latency-shaped — loss numbers
/// are exactly what they would poison. The GatewayLan flavour is read off the
/// summary; `congestion_wordings_stay_latency_shaped` pins the coupling.
fn latency_shaped(f: &Finding) -> bool {
    f.cause == Cause::Bufferbloat
        || (f.cause == Cause::GatewayLan && f.summary.contains("latency inflated"))
}

/// "rx 720 Mb/s" behind `sep` when the platform reports a receive rate, else
/// nothing: macOS and `/proc/net/wireless` have no such figure, and printing
/// a zero there would read as a dead link.
fn rx_rate_note(s: &AppState, sep: &str) -> String {
    s.signal
        .rx_rate_mbps
        .map(|rx| format!("{sep}rx {rx:.0} Mb/s"))
        .unwrap_or_default()
}

/// A finding whose only skewed measurements carry resolver time: slow or
/// flaky DNS lands in dns_ms and in web_ttfb_ms (the fetch resolves first)
/// and in none of the latency, loss or signal fields the fold records. A
/// chronically slow resolver on an otherwise decent link should blank those
/// two, not hold the location at "learning from scratch" forever.
fn dns_shaped(f: &Finding) -> bool {
    matches!(f.cause, Cause::Dns | Cause::LocalDns)
}

/// A finding that skews none of the numbers a fold records. The baseline
/// learns v4 ICMP round trips, loss, DNS timing and signal — broken IPv6
/// (while v4 works), a wrong system clock, hijacked answers and port-level
/// filtering (port 443 dead while 80 and the other egress ports get out)
/// touch none of those, yet any of them can stand for a machine's whole
/// stay on some networks. A filtered hotspot *is* what it is: the folded
/// loss and latency numbers are honest readings of it either way, and
/// blocking the fold just means the location can never establish.
fn skews_nothing_folded(f: &Finding) -> bool {
    matches!(
        f.cause,
        Cause::Ipv6Broken
            | Cause::ClockSkew
            | Cause::DnsHijack
            | Cause::WebFiltered
            | Cause::HttpBlocked
            | Cause::WebTarget
            | Cause::SingleDestination
    )
}

/// Standing long enough that this is the network's weather, not an episode.
/// A continuously-stood finding counts, but so does a recurrent one: a
/// finding that flaps — clearing, re-raising, clearing — still describes
/// what this network *is*, and it is exactly the kind that otherwise holds
/// the location at "learning from scratch" forever (a diner link that is
/// degraded-but-usable for an hour without a ten-minute clean stretch).
/// Occupancy counts finished episodes of the same cause on *this* network
/// inside the window, plus the current stretch.
fn is_weather(s: &AppState, f: &Finding) -> bool {
    let stood = f.since.map(|t| t.elapsed().as_secs()).unwrap_or(0);
    if stood >= th::WEATHER_SECS {
        return true;
    }
    let now = chrono::Utc::now().timestamp();
    let network = s.baseline_key.as_deref();
    let occupied: u64 = s
        .history
        .iter()
        .filter(|e| {
            Some(e.network.as_str()) == network
                && e.cause == f.cause.label()
                && e.at + e.duration_secs as i64 > now - th::WEATHER_WINDOW_SECS
        })
        .map(|e| e.duration_secs)
        .sum::<u64>()
        + stood;
    occupied >= th::WEATHER_SECS
}

/// Which folded fields the suspect seconds of a healthy run contaminated.
/// One bad second taints the whole minute's aggregate, so taints accumulate
/// over the run and blank the matching fields when the minute folds.
#[derive(Clone, Copy, Default)]
struct FoldTaint {
    /// Round-trip fields: gateway/anchor means and p95, and resolver timing,
    /// all RTT-bound. Set by latency-shaped findings and by own load visibly
    /// inflating those paths.
    rtt: bool,
    /// Resolver-time fields only (dns_ms, web_ttfb_ms): a resolver-shaped
    /// finding does not imply inflated round trips.
    dns: bool,
}

fn baseline_step(
    s: &mut AppState,
    healthy_run: &mut u32,
    taint: &mut FoldTaint,
    last_speed_total: &mut Option<usize>,
) -> BaselineIo {
    // Network fingerprint changed (or never resolved): swap baselines.
    let fp = crate::baseline::fingerprint(&s.netinfo);
    match &fp {
        None => {
            if s.baseline_key.is_some() {
                s.baseline_key = None;
                s.baseline = None;
            }
            *healthy_run = 0;
            return BaselineIo::None;
        }
        Some((key, label)) if s.baseline_key.as_deref() != Some(key.as_str()) => {
            *healthy_run = 0;
            *last_speed_total = Some(s.speed_total);
            return BaselineIo::Load {
                key: key.clone(),
                label: label.clone(),
            };
        }
        Some(_) => {}
    }

    let Some(key) = s.baseline_key.clone() else {
        return BaselineIo::None;
    };
    let mut changed = false;

    // A completed speed test overwrites the expected throughput — speed tests
    // are rare enough that an EWMA would never converge. Deliberate user
    // action, so a softer gate than the fold: only a Degraded-or-worse finding
    // (which would genuinely skew a capacity reading) blocks it.
    let new_speedtest = *last_speed_total != Some(s.speed_total);
    if new_speedtest {
        *last_speed_total = Some(s.speed_total);
        let severe = match &s.verdict.current {
            Verdict::Problems(f) => f.iter().any(|x| x.severity >= Severity::Degraded),
            Verdict::Insufficient(_) => true,
            Verdict::Healthy => false,
        };
        // A congested-time test is a lower bound, not the capacity — but a
        // lower bound beats judging load against nothing at all, so it may
        // fill an *empty* slot. The next clean-time test overwrites it.
        let first_reading = s
            .baseline
            .as_ref()
            .is_some_and(|b| b.down_mbps.is_none() && b.up_mbps.is_none());
        if (!severe || first_reading)
            && let (Some(d), Some(u)) = (s.speedtest.down_mbps, s.speedtest.up_mbps)
            && let Some(b) = s.baseline.as_mut()
        {
            b.down_mbps = Some(d);
            b.up_mbps = Some(u);
            changed = true;
        }
    }

    // The fold gate, refined by field failures. Rule one: an *incident* must
    // never teach the baseline. Rule two: an incident only blocks the numbers
    // it actually *skews* — a congested evening or a loaded machine skews
    // latency while leaving loss, signal and medium honest, a slow resolver
    // skews only resolver time, and a port-filtered hotspot skews nothing at
    // all; a location that always runs that way would otherwise sit at
    // "learning from scratch" forever, never able to establish at all. Rule
    // three (the VM and hotel refinement): a Degraded finding that has stood
    // for WEATHER_SECS — or filled it on and off — is not an episode any
    // more, it is what this network *is* — a working-but-poor connection is
    // still a baseline, and the learned loss normals exist precisely so such
    // a location can be graded against its own weather instead of staying
    // solid red forever. So:
    //   - Insufficient data, or any Down-class finding: nothing folds — a
    //     connection that isn't working is not a baseline.
    //   - findings that skew nothing the fold records (broken IPv6 while v4
    //     works, a wrong system clock): ignored outright.
    //   - latency-shaped trouble (inflation/bufferbloat findings, or own
    //     load visibly inflating the paths): fold with the latency fields
    //     blanked — the location establishes, and its latency normals fill
    //     in during genuinely clean minutes.
    //   - resolver-shaped trouble (slow DNS): fold with the resolver-time
    //     fields blanked — the rest of the minute is still honest.
    //   - other Degraded findings (loss, …): block while young; once
    //     standing past WEATHER_SECS — or filling it recurrently — the
    //     minute folds in full: that loss IS the location's normal.
    // Note-class findings never block: a note can be a permanent trait of a
    // location (a gateway that drops ICMP as policy).
    let mut blocked = false;
    let mut latency_suspect = false;
    let mut dns_suspect = false;
    match &s.verdict.current {
        Verdict::Healthy => {}
        Verdict::Insufficient(_) => blocked = true,
        Verdict::Problems(fs) => {
            for f in fs.iter().filter(|f| f.severity >= Severity::Degraded) {
                if f.severity >= Severity::Down {
                    blocked = true;
                } else if skews_nothing_folded(f) {
                    // fold untouched
                } else if latency_shaped(f) {
                    latency_suspect = true;
                } else if dns_shaped(f) {
                    dns_suspect = true;
                } else if !is_weather(s, f) {
                    blocked = true;
                }
            }
        }
    }
    // Own load inflating the gateway/anchors skews the same latency fields,
    // finding or not. Judged on the paths whose numbers fold — not LAN
    // devices or mid-path hops.
    let anchor_norm_ms = s
        .baseline
        .as_ref()
        .filter(|b| b.established())
        .and_then(|b| b.anchor_ms);
    let load_biased = !matches!(own_load(s), OwnLoad::Quiet)
        && s.targets.iter().any(|t| {
            (t.hop_ttl() == Some(1) || (!t.discovered && !s.is_lan_addr(t.addr)))
                && inflated_vs(t, anchor_norm_ms)
        });
    latency_suspect |= load_biased;

    if blocked {
        *healthy_run = 0;
        *taint = FoldTaint::default();
    } else {
        // One suspect second taints the whole minute: the sample aggregates
        // the window, and a spike inside it lands in the mean.
        taint.rtt |= latency_suspect;
        taint.dns |= dns_suspect;
        *healthy_run += 1;
        let uptime_ok = s.started.elapsed().as_secs() > 120;
        if *healthy_run >= 60 && uptime_ok {
            *healthy_run = 0;
            let mut sample = crate::baseline::Sample::take(s);
            if taint.rtt {
                sample.gateway_ms = None;
                sample.gateway_p95_ms = None;
                sample.anchor_ms = None;
                sample.dns_ms = None;
            }
            if taint.dns {
                sample.dns_ms = None;
                sample.web_ttfb_ms = None;
            }
            *taint = FoldTaint::default();
            if let Some(b) = s.baseline.as_mut() {
                b.fold(sample);
                changed = true;
            }
        }
    }

    match (changed && !s.baseline_unsaved, s.baseline.clone()) {
        (true, Some(baseline)) => BaselineIo::Save {
            key,
            baseline: Box::new(baseline),
        },
        _ => BaselineIo::None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    /// A target with `ok` replies (10 ms) followed by `lost` timeouts, so the
    /// *recent* outcomes are the losses.
    fn probe(label: &str, addr: [u8; 4], ok: usize, lost: usize) -> TargetStat {
        let mut t = TargetStat::new(label.into(), IpAddr::V4(Ipv4Addr::from(addr)));
        for _ in 0..ok {
            t.record_reply(10.0);
        }
        for _ in 0..lost {
            t.record_loss();
        }
        t
    }

    /// Three healthy anchors, a healthy discovered gateway, an idle machine.
    fn healthy_state() -> AppState {
        let mut s = AppState::new(vec![
            probe("Cloudflare", [1, 1, 1, 1], 20, 0),
            probe("Google", [8, 8, 8, 8], 20, 0),
            probe("Quad9", [9, 9, 9, 9], 20, 0),
        ]);
        let mut gw = probe("gateway", [192, 168, 1, 1], 20, 0);
        gw.discovered = true;
        s.targets.push(gw);
        s.netinfo.gateway_ip = "192.168.1.1".into();
        s.vitals.cores = vec![10.0; 8];
        s.vitals.cpu_pct = 12.0;
        s
    }

    fn causes(t: &Triage) -> Vec<Cause> {
        t.findings.iter().map(|f| f.cause).collect()
    }

    #[test]
    fn healthy_state_yields_no_findings_and_a_full_ladder() {
        let t = evaluate(&healthy_state());
        assert!(t.findings.is_empty(), "unexpected: {:?}", t.findings);

        // Every area, always, in ladder order — an absent rung would let
        // "not measured" masquerade as "fine".
        let areas: Vec<Area> = t.rungs.iter().map(|r| r.area).collect();
        assert_eq!(
            areas,
            vec![
                Area::Machine,
                Area::Link,
                Area::Gateway,
                Area::Dns,
                Area::IspPath,
                Area::Internet,
                Area::Http,
                Area::Destinations
            ]
        );
        let rung = |a: Area| t.rungs.iter().find(|r| r.area == a).unwrap();
        assert_eq!(rung(Area::Gateway).status, RungStatus::Ok);
        assert_eq!(rung(Area::Internet).status, RungStatus::Ok);
        assert_eq!(rung(Area::Machine).status, RungStatus::Ok);
        // No hop monitor running: unknown, not silently fine.
        assert_eq!(rung(Area::IspPath).status, RungStatus::Unknown);
    }

    #[test]
    fn dead_gateway_with_dead_anchors_is_a_strong_gateway_verdict() {
        let mut s = healthy_state();
        for t in &mut s.targets {
            for _ in 0..15 {
                t.record_loss();
            }
        }
        let t = evaluate(&s);
        let f = &t.findings[0];
        assert_eq!(f.cause, Cause::GatewayLan);
        assert_eq!(f.severity, Severity::Down);
        // Everything behind a dead gateway fails: a consistent story.
        assert_eq!(f.confidence, Confidence::Strong);
    }

    #[test]
    fn icmp_dropping_gateway_with_fine_anchors_is_a_note_not_an_alarm() {
        let mut s = healthy_state();
        let gw = s.targets.iter_mut().find(|t| t.discovered).unwrap();
        for _ in 0..15 {
            gw.record_loss();
        }
        let t = evaluate(&s);
        let f = t
            .findings
            .iter()
            .find(|f| f.cause == Cause::GatewayLan)
            .unwrap();
        // The internet is reachable *through* this "unresponsive" gateway, so
        // it demonstrably forwards — ICMP policy, not an outage. A note, and
        // never the red headline (airport Wi-Fi does this for hours on end).
        assert_eq!(f.severity, Severity::Info);
        assert!(f.summary.contains("drops ICMP"), "got: {}", f.summary);
        assert_eq!(f.confidence, Confidence::Strong);
        // The ladder agrees with the note instead of contradicting it.
        let rung = t.rungs.iter().find(|r| r.area == Area::Gateway).unwrap();
        assert_eq!(rung.status, RungStatus::Ok);
        assert!(rung.detail.contains("drops ICMP"), "got: {}", rung.detail);
    }

    /// The two standing notes — a tunnel in the path, an ICMP-dropping
    /// gateway — describe how the network *is*, not something that started.
    /// They render without the "for 3m 12s" tag; real problems keep it.
    #[test]
    fn policy_notes_are_steady_and_real_problems_are_not() {
        let mut s = healthy_state();
        s.netinfo.tunnel = Some("Cloudflare WARP".into());
        s.netinfo.tunnel_iface = "utun0".into();
        let gw = s.targets.iter_mut().find(|t| t.discovered).unwrap();
        for _ in 0..15 {
            gw.record_loss();
        }
        let t = evaluate(&s);
        let by_cause = |c: Cause| t.findings.iter().find(|f| f.cause == c).unwrap();
        assert!(by_cause(Cause::GatewayLan).steady(), "drops-ICMP note");
        assert!(by_cause(Cause::VpnCaveat).steady(), "tunnel caveat");

        // The same gateway actually failing (anchors dead behind it) is an
        // episode, and its duration is the story.
        let mut s = healthy_state();
        for t in &mut s.targets {
            for _ in 0..15 {
                t.record_loss();
            }
        }
        let t = evaluate(&s);
        assert!(!t.findings[0].steady(), "a real outage keeps its timer");
    }

    /// The performance line grades on a universal scale, so a connection that
    /// is perfectly normal *for its location* still reads poor when the
    /// numbers are poor — and healthy numbers read excellent.
    #[test]
    fn performance_is_absolute_where_the_rungs_are_relative() {
        let p = evaluate(&healthy_state()).performance.expect("has data");
        assert_eq!(p.grade, PerfGrade::Excellent, "10ms/0% loss: {}", p.detail);
        assert!(p.detail.contains("latency 10ms"), "got: {}", p.detail);

        // Satellite-grade RTTs on every anchor: poor, and the detail names
        // the culprit inline.
        let mut s = AppState::new(vec![
            probe_ms("Cloudflare", [1, 1, 1, 1], 400.0),
            probe_ms("Google", [8, 8, 8, 8], 400.0),
            probe_ms("Quad9", [9, 9, 9, 9], 400.0),
        ]);
        s.vitals.cores = vec![10.0; 8];
        let p = evaluate(&s).performance.expect("has data");
        assert_eq!(p.grade, PerfGrade::Poor, "got: {}", p.detail);
        assert!(p.detail.contains("latency 400ms (poor)"), "{}", p.detail);
    }

    /// Bufferbloat votes in the grade only while the speed test that measured
    /// it is fresh: a +294 ms reading from a quarter-hour ago pinning "poor"
    /// under four green rungs contradicted everything else on screen.
    #[test]
    fn bloat_never_votes_in_the_performance_grade() {
        // A speed test's bloat is one deliberately-loaded moment; letting it
        // pin "poor" under minutes of clean live readings contradicted the
        // rest of the screen. Fresh or stale, it stays off the grade line —
        // the speed-test panel and the Bufferbloat finding still report it.
        let mut s = healthy_state();
        s.speedtest.idle_latency_ms = Some(12.0);
        s.speedtest.loaded_latency_ms = Some(306.0);
        for fresh in [
            Some(Instant::now()),
            Instant::now().checked_sub(Duration::from_secs(900)),
        ] {
            s.speedtest.last_run = fresh;
            let p = evaluate(&s).performance.expect("has data");
            assert_eq!(p.grade, PerfGrade::Excellent, "got: {}", p.detail);
            assert!(!p.detail.contains("bloat"), "{}", p.detail);
        }
    }

    /// Like [`probe`], but every reply at the given RTT.
    fn probe_ms(label: &str, addr: [u8; 4], rtt: f64) -> TargetStat {
        let mut t = TargetStat::new(label.into(), IpAddr::V4(Ipv4Addr::from(addr)));
        for _ in 0..20 {
            t.record_reply(rtt);
        }
        t
    }

    #[test]
    fn partially_lossy_gateway_with_fine_anchors_is_only_a_weak_claim() {
        let mut s = healthy_state();
        let gw = s.targets.iter_mut().find(|t| t.discovered).unwrap();
        for _ in 0..4 {
            gw.record_loss();
        }
        let t = evaluate(&s);
        let f = t
            .findings
            .iter()
            .find(|f| f.cause == Cause::GatewayLan)
            .unwrap();
        // Partial loss is not the ICMP-policy signature (that answers nothing
        // at all) — still raised, but contradicted by the fine anchors.
        assert_eq!(f.severity, Severity::Degraded);
        assert_eq!(f.confidence, Confidence::Weak);
        assert!(f.evidence.iter().any(|e| e.contains("deprioritise")));
    }

    #[test]
    fn gateway_fine_but_anchors_dead_blames_the_internet() {
        let mut s = healthy_state();
        for t in s.targets.iter_mut().filter(|t| !t.discovered).take(2) {
            for _ in 0..15 {
                t.record_loss();
            }
        }
        let t = evaluate(&s);
        let f = &t.findings[0];
        assert_eq!(f.cause, Cause::WideInternet);
        assert_eq!(f.severity, Severity::Down);
        // Two of three anchors dead behind a fine gateway is the contrast;
        // without a second line of evidence it is Likely, not Strong.
        assert_eq!(f.confidence, Confidence::Likely);
        assert!(!causes(&t).contains(&Cause::SingleDestination));

        // The HTTP check failing too corroborates it.
        s.http.v4 = crate::app::FamilyProbe::Fail("timeout".into());
        let t = evaluate(&s);
        assert_eq!(t.findings[0].cause, Cause::WideInternet);
        assert_eq!(t.findings[0].confidence, Confidence::Strong);
    }

    #[test]
    fn one_dead_target_amid_consensus_blames_that_destination() {
        let mut s = healthy_state();
        s.targets.push(probe("myserver", [203, 0, 113, 9], 5, 15));
        let t = evaluate(&s);
        let f = &t.findings[0];
        assert_eq!(f.cause, Cause::SingleDestination);
        assert_eq!(f.confidence, Confidence::Strong);
        assert_eq!(f.subject, "myserver");
        assert!(f.summary.contains("your connection is fine"));
        assert!(!causes(&t).contains(&Cause::WideInternet));
        // 75% loss to a target the user added: gone, but that host's
        // problem — a note and an amber rung, never a degraded connection
        // (the footer and the session bar describe the connection).
        assert_eq!(f.severity, Severity::Info);
        let rung = t
            .rungs
            .iter()
            .find(|r| r.area == Area::Destinations)
            .unwrap();
        assert_eq!(rung.status, RungStatus::Warn, "{}", rung.detail);

        // The same disappearance of an *anchor* is a caution about the
        // path: Degraded, and a red destinations rung.
        let mut s = healthy_state();
        let quad9 = s.targets.iter_mut().find(|t| t.label == "Quad9").unwrap();
        for _ in 0..15 {
            quad9.record_loss();
        }
        let t = evaluate(&s);
        let f = t
            .findings
            .iter()
            .find(|f| f.cause == Cause::SingleDestination)
            .unwrap();
        assert_eq!(f.severity, Severity::Degraded, "{}", f.summary);
        let rung = t
            .rungs
            .iter()
            .find(|r| r.area == Area::Destinations)
            .unwrap();
        assert_eq!(rung.status, RungStatus::Bad, "{}", rung.detail);

        // Some loss to one far end while the rest answer: a note, and a
        // caution on the rung — the machine isn't even using that resolver.
        let mut s = healthy_state();
        s.targets.push(probe("Quad9-ish", [203, 0, 113, 10], 17, 3));
        let t = evaluate(&s);
        let f = t
            .findings
            .iter()
            .find(|f| f.cause == Cause::SingleDestination)
            .unwrap();
        assert_eq!(f.severity, Severity::Info);
        let rung = t
            .rungs
            .iter()
            .find(|r| r.area == Area::Destinations)
            .unwrap();
        assert_eq!(rung.status, RungStatus::Warn);
    }

    /// Found in the field: three Fortnite servers added as targets, none of
    /// which answers ICMP, out-voted the three built-in anchors into
    /// "internet unreachable" while the game played on. The user's own
    /// targets are not on the internet jury; a host that has never
    /// answered a ping on this network is quiet, not down.
    #[test]
    fn silent_user_targets_do_not_vote_on_the_internet() {
        let mut s = healthy_state();
        for (i, label) in ["fortnite-1", "fortnite-2", "fortnite-3"]
            .iter()
            .enumerate()
        {
            s.targets
                .push(probe(label, [34, 46, 39, 180 + i as u8], 0, 20));
        }
        let t = evaluate(&s);
        assert!(
            !causes(&t).contains(&Cause::WideInternet),
            "user targets voted: {:?}",
            t.findings
        );
        let rung = |a: Area| t.rungs.iter().find(|r| r.area == a).unwrap();
        assert_eq!(rung(Area::Internet).status, RungStatus::Ok);

        // Each is a note about that host, never a degradation.
        let notes: Vec<&Finding> = t
            .findings
            .iter()
            .filter(|f| f.cause == Cause::SingleDestination)
            .collect();
        assert_eq!(notes.len(), 3);
        for f in &notes {
            assert_eq!(f.severity, Severity::Info, "{}", f.summary);
            assert!(f.summary.contains("doesn't answer pings"), "{}", f.summary);
            assert!(f.summary.contains("your connection is fine"));
            assert!(
                f.evidence.iter().any(|e| e.contains("may not answer ICMP")),
                "{:?}",
                f.evidence
            );
        }
        // The destinations rung names them as quiet, and stays off red.
        let d = rung(Area::Destinations);
        assert_eq!(d.status, RungStatus::Warn, "{}", d.detail);
        assert!(
            d.detail.starts_with("never answered pings:"),
            "{}",
            d.detail
        );
        assert!(!d.detail.contains("struggling"), "{}", d.detail);

        // And the performance grade is the anchors' 0% loss, not a median
        // dragged to 100% by hosts that were never going to answer.
        let perf = t.performance.expect("anchors have data");
        assert!(
            !perf.detail.contains("loss 100%"),
            "silent targets in the median: {}",
            perf.detail
        );

        // A target that answered and then went away is a real disappearance
        // — worded as one, listed as struggling — but still that host's
        // problem: a note, and the rung no redder than amber, because the
        // user's list never colours the connection.
        s.targets.push(probe("myserver", [203, 0, 113, 9], 5, 15));
        let t = evaluate(&s);
        assert!(!causes(&t).contains(&Cause::WideInternet));
        let f = t.findings.iter().find(|f| f.subject == "myserver").unwrap();
        assert_eq!(f.severity, Severity::Info);
        assert!(f.summary.contains("unreachable"), "{}", f.summary);
        assert_eq!(
            session_state(&Verdict::Problems(t.findings.clone())),
            crate::session::SessionState::Healthy,
            "user targets painted the bar"
        );
        let d = t
            .rungs
            .iter()
            .find(|r| r.area == Area::Destinations)
            .unwrap();
        assert_eq!(d.status, RungStatus::Warn, "{}", d.detail);
        assert!(d.detail.contains("struggling: myserver"), "{}", d.detail);
        assert!(d.detail.contains("never answered pings:"), "{}", d.detail);
    }

    /// A quiet host whose web service answers is up, not unreachable — the
    /// web answering is proof, not a reason to promote silence to a fault
    /// (found in the field: an AWS game server serving HTTPS read
    /// "unreachable" at Degraded beside two identical hosts reading quiet).
    /// A quiet host whose web service *went dark* has genuinely gone away.
    #[test]
    fn a_quiet_host_whose_web_answers_is_up_not_unreachable() {
        let mut s = healthy_state();
        let mut web_up = probe("game-web", [3, 129, 132, 108], 0, 20);
        web_up.web.status = crate::app::WebStatus::Web;
        web_up.web.fails = 0;
        s.targets.push(web_up);
        let mut web_gone = probe("game-gone", [3, 129, 132, 109], 0, 20);
        web_gone.web.status = crate::app::WebStatus::Web;
        web_gone.web.fails = 3;
        s.targets.push(web_gone);

        let t = evaluate(&s);
        let by = |subject: &str| t.findings.iter().find(|f| f.subject == subject).unwrap();
        let up = by("game-web");
        assert_eq!(up.severity, Severity::Info, "{}", up.summary);
        assert!(
            up.summary.contains("doesn't answer pings"),
            "{}",
            up.summary
        );
        assert!(
            up.evidence
                .iter()
                .any(|e| e.contains("web service answers")),
            "{:?}",
            up.evidence
        );
        let gone = by("game-gone");
        // Gone for real, worded so — but a user's target, so still a note.
        assert_eq!(gone.severity, Severity::Info, "{}", gone.summary);
        assert!(gone.summary.contains("unreachable"), "{}", gone.summary);

        let d = t
            .rungs
            .iter()
            .find(|r| r.area == Area::Destinations)
            .unwrap();
        assert!(
            d.detail.contains("never answered pings: game-web"),
            "{}",
            d.detail
        );
        assert!(d.detail.contains("struggling: game-gone"), "{}", d.detail);
    }

    /// With no built-in anchor configured at all, the user's endpoints are
    /// the only jury there is, and vote as they always did.
    #[test]
    fn without_builtin_anchors_the_users_targets_are_the_jury() {
        let mut s = healthy_state();
        s.targets.retain(|t| t.discovered);
        s.targets.push(probe("a", [203, 0, 113, 1], 20, 0));
        s.targets.push(probe("b", [203, 0, 113, 2], 5, 15));
        s.targets.push(probe("c", [203, 0, 113, 3], 5, 15));
        let t = evaluate(&s);
        assert_eq!(t.findings[0].cause, Cause::WideInternet, "{:?}", t.findings);
    }

    #[test]
    fn dns_failing_while_ping_works_is_a_strong_dns_verdict() {
        let mut s = healthy_state();
        let mut p = crate::app::DnsProbe::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)));
        for _ in 0..10 {
            p.record(None);
        }
        p.status = "timeout".into();
        s.dns = vec![p];
        let t = evaluate(&s);
        let f = &t.findings[0];
        assert_eq!(f.cause, Cause::Dns);
        assert_eq!(f.severity, Severity::Down);
        assert!(!f.symptom, "ping works, so DNS is the cause, not a symptom");
        // The anchors-fine contrast makes it Likely; the HTTP check (which
        // resolves a name) failing as well is the corroboration for Strong.
        assert_eq!(f.confidence, Confidence::Likely);
        s.http.v4 = crate::app::FamilyProbe::Fail("dns error".into());
        let t = evaluate(&s);
        assert_eq!(t.findings[0].confidence, Confidence::Strong);
    }

    /// Which resolver fails decides the verdict. The LAN's own resolver down
    /// while public ones answer is the network's DNS gone — the NAS and the
    /// printer stop resolving — and must not read as "connection healthy";
    /// a public resolver down while the LAN's answers stays a footnote.
    #[test]
    fn a_failing_local_resolver_is_degraded_not_a_footnote() {
        let probe = |a: [u8; 4], ok: bool| {
            let mut p = crate::app::DnsProbe::new(IpAddr::V4(Ipv4Addr::from(a)));
            for _ in 0..10 {
                p.record(if ok { Some(12.0) } else { None });
            }
            if !ok {
                p.status = "timeout".into();
            }
            p
        };
        let mut s = healthy_state();
        s.netinfo.iface = "en0".into();
        s.netinfo.ipv4 = vec!["192.168.1.89/23".into()];
        s.netinfo.dns = vec![
            "192.168.1.4".into(),
            "172.64.36.1".into(),
            "172.64.36.2".into(),
        ];
        s.netinfo.dns_search = vec!["thorpevillage.local".into()];
        s.dns = vec![
            probe([192, 168, 1, 4], false),
            probe([172, 64, 36, 1], true),
            probe([172, 64, 36, 2], true),
        ];
        let t = evaluate(&s);
        let f = t
            .findings
            .iter()
            .find(|f| f.cause == Cause::LocalDns)
            .expect("the local resolver failing is its own finding");
        assert_eq!(f.severity, Severity::Degraded);
        assert!(f.summary.contains("internet OK"), "{}", f.summary);
        assert!(f.summary.contains("won't resolve"), "{}", f.summary);
        // First in the OS order → Strong; the search domain names the loss.
        assert_eq!(f.confidence, Confidence::Strong);
        assert!(
            f.evidence.iter().any(|e| e.contains("thorpevillage.local")),
            "{:?}",
            f.evidence
        );
        assert!(
            f.evidence
                .iter()
                .any(|e| e.contains("waits on its timeout"))
        );
        let rung = t.rungs.iter().find(|r| r.area == Area::Dns).unwrap();
        assert!(
            rung.detail.contains("local resolver 192.168.1.4"),
            "{}",
            rung.detail
        );

        // The mirror case: a public resolver down, the LAN's fine — a note.
        s.dns = vec![
            probe([192, 168, 1, 4], true),
            probe([172, 64, 36, 1], false),
            probe([172, 64, 36, 2], true),
        ];
        let t = evaluate(&s);
        assert!(!causes(&t).contains(&Cause::LocalDns));
        let f = t.findings.iter().find(|f| f.cause == Cause::Dns).unwrap();
        assert_eq!(f.severity, Severity::Info);
        assert!(f.summary.contains("others fine"));
    }

    /// A resolver that answered for an hour and then died must read as
    /// failing within a minute — the judgement is on the recent window, not
    /// the session totals.
    #[test]
    fn dns_is_judged_on_the_recent_window() {
        let mut s = healthy_state();
        let mut p = crate::app::DnsProbe::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)));
        for _ in 0..500 {
            p.record(Some(12.0));
        }
        for _ in 0..crate::app::DNS_RECENT {
            p.record(None);
        }
        assert_eq!(p.fail_pct(), 100.0);
        s.dns = vec![p];
        let t = evaluate(&s);
        assert_eq!(t.findings[0].cause, Cause::Dns);
        assert_eq!(t.findings[0].severity, Severity::Down);

        // And once it recovers, the outage stops being reported just as fast.
        for _ in 0..crate::app::DNS_RECENT {
            s.dns[0].record(Some(12.0));
        }
        assert!(!causes(&evaluate(&s)).contains(&Cause::Dns));
    }

    /// A speed test saturates the link on purpose, so the loss and latency it
    /// causes must not be reported as the network failing — during the run,
    /// or in the recent window just after it.
    #[test]
    fn speed_test_load_is_not_pinned_on_the_network() {
        use std::time::{Duration, Instant};
        let mut s = healthy_state();
        let gw = s.targets.iter_mut().find(|t| t.discovered).unwrap();
        for _ in 0..8 {
            gw.record_loss();
        }
        // With no test in the picture this is a gateway finding.
        assert!(causes(&evaluate(&s)).contains(&Cause::GatewayLan));
        // While one runs, the loss is the test's own load.
        s.speedtest.status = crate::app::SpeedStatus::Running;
        assert!(!causes(&evaluate(&s)).contains(&Cause::GatewayLan));
        // Just finished: samples taken under load are still in the window.
        s.speedtest.status = crate::app::SpeedStatus::Done;
        s.speedtest.last_run = Some(Instant::now());
        assert!(!causes(&evaluate(&s)).contains(&Cause::GatewayLan));
        // Long over: continuing loss is the network's again. (checked_sub —
        // a freshly booted machine may not have 120s of Instant behind it.)
        if let Some(t) = Instant::now().checked_sub(Duration::from_secs(120)) {
            s.speedtest.last_run = Some(t);
            assert!(causes(&evaluate(&s)).contains(&Cause::GatewayLan));
        }
    }

    /// The whole point of the ladder: with the gateway dead, DNS timing out is
    /// a symptom and must not headline — however loud it is.
    #[test]
    fn a_dead_gateway_outranks_the_dns_failure_behind_it() {
        let mut s = healthy_state();
        // Gateway at partial loss (Degraded), DNS at total loss (Down).
        let gw = s.targets.iter_mut().find(|t| t.discovered).unwrap();
        for _ in 0..8 {
            gw.record_loss();
        }
        let mut p = crate::app::DnsProbe::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)));
        for _ in 0..10 {
            p.record(None);
        }
        s.dns = vec![p];
        let t = evaluate(&s);
        assert_eq!(t.findings[0].cause, Cause::GatewayLan, "{:?}", causes(&t));
        let dns = t.findings.iter().find(|f| f.cause == Cause::Dns).unwrap();
        assert!(dns.symptom);
        assert_eq!(
            dns.severity,
            Severity::Down,
            "still reported at its real severity"
        );
    }

    /// Cable out: the answer is "not connected", not whatever failed first.
    #[test]
    fn no_default_route_is_the_bottom_rung_and_explains_everything() {
        let mut s = healthy_state();
        s.link_lost = true;
        s.netinfo.medium = LinkMedium::WiFi;
        for t in s.targets.iter_mut() {
            for _ in 0..20 {
                t.record_loss();
            }
        }
        let mut p = crate::app::DnsProbe::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)));
        for _ in 0..10 {
            p.record(None);
        }
        s.dns = vec![p];
        let t = evaluate(&s);
        assert_eq!(t.findings[0].cause, Cause::NoLink);
        assert_eq!(t.findings[0].severity, Severity::Down);
        assert!(t.findings[0].summary.contains("Wi-Fi"));
        assert!(
            t.findings
                .iter()
                .skip(1)
                .all(|f| f.symptom || f.cause.is_caveat())
        );
        let link = t.rungs.iter().find(|r| r.area == Area::Link).unwrap();
        assert_eq!(link.status, RungStatus::Bad);
    }

    #[test]
    fn a_self_assigned_address_means_no_dhcp() {
        let mut s = healthy_state();
        s.netinfo.iface = "en0".into();
        s.netinfo.ipv4 = vec!["169.254.12.7/16".into()];
        s.netinfo.gateway_ip = "-".into();
        assert_eq!(link_state(&s), LinkState::SelfAssigned);
        let t = evaluate(&s);
        assert_eq!(t.findings[0].cause, Cause::NoLink);
        assert!(t.findings[0].summary.contains("no DHCP lease"));

        // A real address but no gateway is the other flavour.
        s.netinfo.ipv4 = vec!["192.168.1.20/24".into()];
        assert_eq!(link_state(&s), LinkState::NoGateway);
        s.netinfo.gateway_ip = "192.168.1.1".into();
        assert_eq!(link_state(&s), LinkState::Up);
    }

    /// A printer on the LAN being off is not an internet finding and must not
    /// vote against the anchors' consensus.
    #[test]
    fn a_lan_target_is_judged_locally() {
        let mut s = healthy_state();
        s.netinfo.iface = "en0".into();
        s.netinfo.ipv4 = vec!["192.168.1.20/24".into()];
        s.targets.push(probe("printer", [192, 168, 1, 50], 0, 20));
        let t = evaluate(&s);
        let f = t.findings.iter().find(|f| f.subject == "printer").unwrap();
        assert!(f.summary.contains("on your local network"));
        assert!(!causes(&t).contains(&Cause::WideInternet));
        let internet = t.rungs.iter().find(|r| r.area == Area::Internet).unwrap();
        assert_eq!(
            internet.status,
            RungStatus::Ok,
            "the LAN device did not vote"
        );
    }

    /// The MTR rule: loss at hop 3 that the later hops don't show is hop 3
    /// rate-limiting its own ICMP replies, not the ISP path failing.
    #[test]
    fn hop_loss_that_does_not_persist_is_not_the_isp() {
        let mut s = healthy_state();
        for t in s.targets.iter_mut().filter(|t| !t.discovered).take(2) {
            for _ in 0..15 {
                t.record_loss();
            }
        }
        let hop = |ttl: u8, ok: usize, lost: usize| crate::app::MonitoredHop {
            ttl,
            addr: Some(IpAddr::V4(Ipv4Addr::new(10, 0, ttl, 1))),
            stat: Some(probe("hop", [10, 0, ttl, 1], ok, lost)),
        };
        let mut m = crate::app::HopMonitor {
            target: "Cloudflare".into(),
            dest: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            hops: vec![
                hop(1, 20, 0),
                hop(2, 20, 0),
                hop(3, 8, 12),
                hop(4, 20, 0),
                hop(5, 20, 0),
            ],
            discovering: false,
            generation: 1,
            selected: 0,
        };
        s.hop_monitor = Some(m.clone());
        let t = evaluate(&s);
        assert_eq!(t.findings[0].cause, Cause::WideInternet, "{:?}", causes(&t));

        // Loss from hop 3 onward, carried by every later hop: that *is* the ISP.
        m.hops = vec![
            hop(1, 20, 0),
            hop(2, 20, 0),
            hop(3, 8, 12),
            hop(4, 6, 14),
            hop(5, 5, 15),
        ];
        s.hop_monitor = Some(m);
        let t = evaluate(&s);
        assert_eq!(t.findings[0].cause, Cause::IspHop, "{:?}", causes(&t));
        assert!(t.findings[0].summary.contains("hop 3"));
    }

    /// Behind hypervisor/carrier NAT no early hop ever answers the walk. The
    /// rung used to claim "no path monitor — [m] to watch every hop" while
    /// exactly that monitor was running; now it reports what is actually
    /// known: the hops are silent and the path demonstrably forwards.
    #[test]
    fn a_running_monitor_with_silent_early_hops_is_not_called_absent() {
        let mut s = healthy_state();
        let dead = |ttl: u8| crate::app::MonitoredHop {
            ttl,
            addr: None,
            stat: None,
        };
        let dest = IpAddr::V4(Ipv4Addr::new(104, 18, 18, 40));
        let m = crate::app::HopMonitor {
            target: "octomon.dev".into(),
            dest,
            hops: vec![
                crate::app::MonitoredHop {
                    ttl: 1,
                    addr: Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))),
                    stat: Some(probe("gateway", [192, 168, 1, 1], 20, 0)),
                },
                dead(2),
                dead(3),
                dead(4),
                crate::app::MonitoredHop {
                    ttl: crate::app::MonitoredHop::DEST_TTL,
                    addr: Some(dest),
                    stat: Some(probe("octomon.dev", [104, 18, 18, 40], 20, 0)),
                },
            ],
            discovering: false,
            generation: 1,
            selected: 0,
        };
        s.hop_monitor = Some(m.clone());
        let t = evaluate(&s);
        let rung = t.rungs.iter().find(|r| r.area == Area::IspPath).unwrap();
        assert_eq!(rung.status, RungStatus::Ok, "{}", rung.detail);
        assert!(rung.detail.contains("path forwards"), "{}", rung.detail);
        assert!(!rung.detail.contains("no path monitor"), "{}", rung.detail);

        // Nothing beyond the gateway answering at all: unknown, but still
        // reported as a watch in progress rather than an absent monitor.
        let mut quiet = m;
        quiet.hops.pop();
        s.hop_monitor = Some(quiet);
        let t = evaluate(&s);
        let rung = t.rungs.iter().find(|r| r.area == Area::IspPath).unwrap();
        assert_eq!(rung.status, RungStatus::Unknown, "{}", rung.detail);
        assert!(rung.detail.contains("watching the path"), "{}", rung.detail);
    }

    #[test]
    fn a_working_reference_resolver_turns_dns_down_into_switch_dns() {
        let mut s = healthy_state();
        let mut mine = crate::app::DnsProbe::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)));
        for _ in 0..10 {
            mine.record(None);
        }
        let mut reference = crate::app::DnsProbe::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
        reference.reference = true;
        for _ in 0..10 {
            reference.record(Some(9.0));
        }
        s.dns = vec![mine, reference];
        let t = evaluate(&s);
        let f = &t.findings[0];
        assert_eq!(f.cause, Cause::Dns);
        assert!(f.summary.contains("switch DNS"), "{}", f.summary);
        assert_eq!(
            f.confidence,
            Confidence::Strong,
            "the reference corroborates"
        );
        // The reference is not a rung of *this network's* DNS.
        let rung = t.rungs.iter().find(|r| r.area == Area::Dns).unwrap();
        assert_eq!(rung.status, RungStatus::Bad);
    }

    #[test]
    fn a_dead_reference_while_own_dns_works_is_a_filtered_network_note() {
        let mut s = healthy_state();
        let mut mine = crate::app::DnsProbe::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)));
        for _ in 0..10 {
            mine.record(Some(8.0));
        }
        let mut reference = crate::app::DnsProbe::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
        reference.reference = true;
        for _ in 0..10 {
            reference.record(None);
        }
        reference.status = "timeout".into();
        s.dns = vec![mine, reference];
        let t = evaluate(&s);
        let f = t.findings.iter().find(|f| f.cause == Cause::Dns).unwrap();
        assert_eq!(f.severity, Severity::Info);
        assert!(
            f.summary.contains("outside resolvers blocked"),
            "{}",
            f.summary
        );
    }

    #[test]
    fn a_resolver_answering_nonexistent_names_is_a_hijack() {
        let mut s = healthy_state();
        let mut mine = crate::app::DnsProbe::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)));
        for _ in 0..10 {
            mine.record(Some(8.0));
        }
        mine.hijack = Some(true);
        let mut reference = crate::app::DnsProbe::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
        reference.reference = true;
        reference.hijack = Some(false);
        for _ in 0..10 {
            reference.record(Some(9.0));
        }
        s.dns = vec![mine, reference];
        let t = evaluate(&s);
        let f = t
            .findings
            .iter()
            .find(|f| f.cause == Cause::DnsHijack)
            .unwrap();
        assert_eq!(f.severity, Severity::Degraded);
        assert_eq!(f.confidence, Confidence::Strong, "reference said NXDOMAIN");
        assert!(f.summary.contains("192.168.1.1"));
    }

    #[test]
    fn a_skewed_clock_is_a_finding_of_its_own() {
        let mut s = healthy_state();
        s.clock.ntp_offset_ms = Some(-400_000.0);
        let t = evaluate(&s);
        let f = t
            .findings
            .iter()
            .find(|f| f.cause == Cause::ClockSkew)
            .unwrap();
        assert_eq!(f.severity, Severity::Degraded);
        assert!(f.summary.contains("6m 40s slow"), "{}", f.summary);
        // Half a minute is a note, not a problem.
        s.clock.ntp_offset_ms = Some(45_000.0);
        let t = evaluate(&s);
        let f = t
            .findings
            .iter()
            .find(|f| f.cause == Cause::ClockSkew)
            .unwrap();
        assert_eq!(f.severity, Severity::Info);
        // The HTTP-date fallback is coarser: Likely, not Strong.
        s.clock.ntp_offset_ms = None;
        s.clock.record_http_skew(400_000.0);
        assert!(
            !causes(&evaluate(&s)).contains(&Cause::ClockSkew),
            "one HTTP Date reading alone is never believed"
        );
        s.clock.record_http_skew(401_000.0);
        // Two agreeing readings: believed, but as a note — the Date header
        // is coarse and comes from whatever answered the HTTP check.
        let f = evaluate(&s);
        let f = f
            .findings
            .iter()
            .find(|f| f.cause == Cause::ClockSkew)
            .unwrap();
        assert_eq!(f.severity, Severity::Info);
        // Readings that disagree cancel each other out.
        s.clock.record_http_skew(-27_000_000.0);
        assert!(!causes(&evaluate(&s)).contains(&Cause::ClockSkew));
        // Once the outlier has aged out of the window, agreement returns.
        s.clock.record_http_skew(400_500.0);
        s.clock.record_http_skew(400_800.0);
        s.clock.record_http_skew(400_600.0);
        let t = evaluate(&s);
        let f = t
            .findings
            .iter()
            .find(|f| f.cause == Cause::ClockSkew)
            .unwrap();
        assert_eq!(f.confidence, Confidence::Likely);
    }

    /// Colour and analysis share one question — worse than it should be
    /// *here*? — so a far-away path is not red for being far away.
    #[test]
    fn rtt_grade_is_relative_with_absolute_floors() {
        use RttGrade::*;
        // No reference: the absolute scale.
        assert_eq!(rtt_grade(40.0, None), Good);
        assert_eq!(rtt_grade(100.0, None), Warn);
        assert_eq!(rtt_grade(200.0, None), Bad);
        // A 2 ms LAN gateway: the floors hold, so 40 ms is still fine and
        // 160 ms still bad — not 3 ms and 6 ms.
        assert_eq!(rtt_grade(40.0, Some(2.0)), Good);
        assert_eq!(rtt_grade(100.0, Some(2.0)), Warn);
        assert_eq!(rtt_grade(160.0, Some(2.0)), Bad);
        // A 156 ms VPN exit: 170 is normal, 400 a caution, 600 bad.
        assert_eq!(rtt_grade(170.0, Some(156.0)), Good);
        assert_eq!(rtt_grade(400.0, Some(156.0)), Warn);
        assert_eq!(rtt_grade(600.0, Some(156.0)), Bad);

        // The reference is the session floor, lowered to the learned normal so
        // a session that started degraded is still judged honestly.
        let mut s = healthy_state();
        let t = probe("x", [203, 0, 113, 5], 5, 0);
        let mut t = t;
        t.min_ever_ms = Some(150.0);
        assert_eq!(rtt_reference(&t, &s), Some(150.0));
        s.baseline = Some(crate::baseline::Baseline {
            anchor_ms: Some(20.0),
            samples: 40,
            ..Default::default()
        });
        assert_eq!(rtt_reference(&t, &s), Some(20.0));
    }

    /// Wi-Fi with no signal sample yet is not measured, so it is not "ok".
    #[test]
    fn wifi_without_signal_data_reads_unknown_not_ok() {
        let mut s = healthy_state();
        s.netinfo.iface = "en0".into();
        s.netinfo.medium = LinkMedium::WiFi;
        s.signal.present = false;
        let t = evaluate(&s);
        let link = t.rungs.iter().find(|r| r.area == Area::Link).unwrap();
        assert_eq!(link.status, RungStatus::Unknown);
    }

    /// The Windows DNS-filter lesson: loopback resolvers (127.0.2.x) that
    /// answer the OS but not octomon's probes get named as what they are.
    #[test]
    fn loopback_resolvers_are_named_a_local_proxy() {
        let mut s = healthy_state();
        let mut p = crate::app::DnsProbe::new(IpAddr::V4(Ipv4Addr::new(127, 0, 2, 2)));
        for _ in 0..10 {
            p.record(None);
        }
        p.status = "connection reset".into();
        s.dns = vec![p];
        s.http.v4 = crate::app::FamilyProbe::Ok(30.0);
        let t = evaluate(&s);
        let f = t.findings.iter().find(|f| f.cause == Cause::Dns).unwrap();
        assert_eq!(f.severity, Severity::Info);
        assert!(f.summary.contains("local DNS proxy"), "{}", f.summary);
    }

    /// The hotspot lesson: a carrier network handed out a link-local resolver
    /// octomon couldn't probe, while resolution worked fine. Working HTTP
    /// (which resolved a hostname) must cap the DNS claim at an Info note.
    #[test]
    fn dns_probe_failures_defer_to_a_working_http_check() {
        let mut s = healthy_state();
        let mut p = crate::app::DnsProbe::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)));
        for _ in 0..10 {
            p.record(None);
        }
        p.status = "No route to host".into();
        s.dns = vec![p];
        s.http.v4 = crate::app::FamilyProbe::Ok(30.0);

        let t = evaluate(&s);
        let f = t.findings.iter().find(|f| f.cause == Cause::Dns).unwrap();
        assert_eq!(
            f.severity,
            Severity::Info,
            "not a Down claim: {}",
            f.summary
        );
        assert!(f.summary.contains("names still resolve"));
        assert!(f.evidence.iter().any(|e| e.contains("HTTP check")));
    }

    #[test]
    fn a_web_server_that_stops_answering_is_a_finding_only_if_it_served_before() {
        use crate::app::WebStatus;
        let mut s = healthy_state();
        s.targets.push({
            let mut t = probe("bbc.co.uk", [151, 101, 0, 81], 20, 0);
            t.hostname = Some("bbc.co.uk".into());
            t.web.status = WebStatus::Web;
            t.web.fails = 3;
            t
        });
        let t = evaluate(&s);
        let f = t
            .findings
            .iter()
            .find(|f| f.cause == Cause::WebTarget)
            .unwrap();
        assert_eq!(f.subject, "bbc.co.uk");
        assert!(f.summary.contains("ping still fine"));

        // A target that never served HTTP is never judged on it.
        let mut s = healthy_state();
        s.targets.push({
            let mut t = probe("Quad9", [9, 9, 9, 10], 20, 0);
            t.web.status = WebStatus::NoService;
            t
        });
        assert!(!causes(&evaluate(&s)).contains(&Cause::WebTarget));

        // And under a captive portal the portal owns the story.
        let mut s = healthy_state();
        s.http.v4 = crate::app::FamilyProbe::Captive(None);
        s.targets.push({
            let mut t = probe("bbc.co.uk", [151, 101, 0, 81], 20, 0);
            t.web.status = WebStatus::Web;
            t.web.fails = 5;
            t
        });
        let c = causes(&evaluate(&s));
        assert!(c.contains(&Cause::CaptivePortal));
        assert!(!c.contains(&Cause::WebTarget));
    }

    /// The Unifi lesson, part 1: one dropped ping in a 20-sample window is 5%
    /// — exactly the "bad" threshold — and produced "Google degraded" blips
    /// all afternoon on a healthy network. One packet is not an outage.
    #[test]
    fn one_lost_packet_is_not_a_finding() {
        let mut s = healthy_state();
        let google = s.targets.iter_mut().find(|t| t.label == "Google").unwrap();
        google.record_loss();
        assert!(
            evaluate(&s).findings.is_empty(),
            "single packet blip must stay quiet"
        );
        // Two lost packets is a pattern.
        let google = s.targets.iter_mut().find(|t| t.label == "Google").unwrap();
        google.record_loss();
        assert!(!evaluate(&s).findings.is_empty());
    }

    /// The Unifi lesson, part 2: a Wi-Fi gateway with a 2ms idle floor drifts
    /// into the 30s constantly on a *good* network — that is weather, and it
    /// flapped "latency inflated" every minute or two.
    #[test]
    fn wifi_weather_in_the_thirties_is_not_inflation() {
        let mut s = healthy_state();
        let gw = s.targets.iter_mut().find(|t| t.discovered).unwrap();
        gw.reset();
        for _ in 0..5 {
            gw.record_reply(2.0);
        }
        for _ in 0..20 {
            gw.record_reply(34.0);
        }
        assert!(
            !causes(&evaluate(&s)).contains(&Cause::GatewayLan),
            "34ms mean on a 2ms floor is below the inflation floor"
        );
    }

    /// The Unifi lesson, part 3: where an established baseline says the
    /// current reading is normal for this network, the absolute inflation
    /// rule loses the argument. Loss keeps its vote regardless.
    #[test]
    fn the_baseline_can_veto_an_inflation_claim() {
        let mut s = healthy_state();
        let gw = s.targets.iter_mut().find(|t| t.discovered).unwrap();
        gw.reset();
        for _ in 0..5 {
            gw.record_reply(5.0);
        }
        for _ in 0..20 {
            gw.record_reply(70.0); // above the absolute floor: would raise
        }
        assert!(causes(&evaluate(&s)).contains(&Cause::GatewayLan));

        // Same readings, but this network's learned normal is ~65ms (a slow
        // powerline backhaul, say): not a finding, just how it is here.
        s.baseline = Some(crate::baseline::Baseline {
            label: "SlowNet".into(),
            samples: 10,
            gateway_ms: Some(65.0),
            ..Default::default()
        });
        assert!(!causes(&evaluate(&s)).contains(&Cause::GatewayLan));
    }

    /// The mandatory wrongness test: simultaneous causes must BOTH be reported,
    /// with the network cause ranked above the machine caveat.
    #[test]
    fn cpu_spike_never_hides_a_dead_gateway() {
        let mut s = healthy_state();
        s.vitals.cpu_pct = 97.0;
        s.vitals.cores = vec![97.0; 8];
        for t in &mut s.targets {
            for _ in 0..15 {
                t.record_loss();
            }
        }
        let t = evaluate(&s);
        let c = causes(&t);
        assert_eq!(c[0], Cause::GatewayLan, "network cause must rank first");
        assert!(c.contains(&Cause::Machine), "but the CPU is still reported");
    }

    /// A machine finding stays behind network causes whatever its severity.
    /// Throttling is a note now, so severity alone would sort it last; the
    /// caveat rule is what guarantees it even if that changes again.
    #[test]
    fn caveat_class_never_outranks_a_network_cause() {
        let mut s = healthy_state();
        s.vitals.throttled = true;
        let gw = s.targets.iter_mut().find(|t| t.discovered).unwrap();
        for _ in 0..3 {
            gw.record_loss(); // ~13% recent loss: Degraded
        }
        let t = evaluate(&s);
        assert_eq!(causes(&t)[0], Cause::GatewayLan);
        assert!(causes(&t).contains(&Cause::Machine));
    }

    /// A warm laptop on a perfect connection is a note, not a problem: the
    /// footer keeps "connection healthy", and the machine rung reads amber
    /// like the other machine notes rather than red.
    #[test]
    fn throttling_alone_is_a_note_and_an_amber_rung() {
        let mut s = healthy_state();
        s.vitals.throttled = true;
        let t = evaluate(&s);
        let f = &t.findings[0];
        assert_eq!(f.cause, Cause::Machine);
        assert_eq!(f.severity, Severity::Info);
        assert!(f.summary.contains("held back"), "{}", f.summary);
        let rung = t.rungs.iter().find(|r| r.area == Area::Machine).unwrap();
        assert_eq!(rung.status, RungStatus::Warn);
        assert!(rung.detail.contains("cpu held back"), "{}", rung.detail);
    }

    /// CPU pegged plus either of the other two: the readings above the rung
    /// are suspect, so this is the one machine state that goes red, as a
    /// single Degraded finding carrying all the facts rather than three notes.
    #[test]
    fn pegged_cpu_plus_throttling_or_swapping_is_saturated_and_red() {
        for (mem, throttled) in [(95.0, false), (10.0, true), (95.0, true)] {
            let mut s = healthy_state();
            s.vitals.cpu_pct = 96.0;
            s.vitals.mem_pressure_pct = mem;
            s.vitals.throttled = throttled;
            let t = evaluate(&s);
            let machine: Vec<&Finding> = t
                .findings
                .iter()
                .filter(|f| f.cause == Cause::Machine)
                .collect();
            assert_eq!(machine.len(), 1, "one finding, not a pile of notes");
            assert_eq!(machine[0].severity, Severity::Degraded);
            assert!(
                machine[0].summary.starts_with("machine saturated"),
                "{}",
                machine[0].summary
            );
            let rung = t.rungs.iter().find(|r| r.area == Area::Machine).unwrap();
            assert_eq!(
                rung.status,
                RungStatus::Bad,
                "mem {mem} throttled {throttled}"
            );
        }
    }

    /// Without the CPU pegged, swapping and throttling together are still two
    /// notes and an amber rung: neither disturbs the probes.
    #[test]
    fn swapping_and_throttling_without_cpu_stay_notes() {
        let mut s = healthy_state();
        s.vitals.mem_pressure_pct = 95.0;
        s.vitals.throttled = true;
        let t = evaluate(&s);
        assert!(t.findings.iter().all(|f| f.severity == Severity::Info));
        assert_eq!(
            t.findings
                .iter()
                .filter(|f| f.cause == Cause::Machine)
                .count(),
            2
        );
        let rung = t.rungs.iter().find(|r| r.area == Area::Machine).unwrap();
        assert_eq!(rung.status, RungStatus::Warn);
    }

    /// Cable errors are judged over the window, in tiers, under their own
    /// cause: a note from a tenth of a percent, degraded from one percent,
    /// and never from a handful of frames on an idle link.
    #[test]
    fn wired_errors_are_tiered_windowed_and_not_wifi() {
        let link_rung = |t: &Triage| {
            t.rungs
                .iter()
                .find(|r| r.area == Area::Link)
                .unwrap()
                .status
        };
        let wired = || {
            let mut s = healthy_state();
            s.netinfo.medium = LinkMedium::Ethernet;
            s
        };

        // Too few frames to rate: one bad frame in forty is not 2.5%.
        let mut s = wired();
        s.link_errors.record(1.0, 40, 1);
        let t = evaluate(&s);
        assert!(!causes(&t).contains(&Cause::WiredLink));
        assert_eq!(link_rung(&t), RungStatus::Ok);

        // 0.3% over a busy window: a note and an amber rung.
        let mut s = wired();
        for _ in 0..10 {
            s.link_errors.record(1.0, 1000, 3);
        }
        let t = evaluate(&s);
        let f = t
            .findings
            .iter()
            .find(|f| f.cause == Cause::WiredLink)
            .unwrap();
        assert_eq!(f.severity, Severity::Info);
        assert!(f.summary.contains("creeping"), "{}", f.summary);
        assert_eq!(link_rung(&t), RungStatus::Warn);

        // 2% over the window: degraded, red, and filed as a wired cause so
        // the history never calls a cable fault "Wi-Fi".
        let mut s = wired();
        for _ in 0..10 {
            s.link_errors.record(1.0, 1000, 20);
        }
        let t = evaluate(&s);
        let f = t
            .findings
            .iter()
            .find(|f| f.cause == Cause::WiredLink)
            .unwrap();
        assert_eq!(f.severity, Severity::Degraded);
        assert_eq!(f.cause.label(), "wired-link");
        assert!(!causes(&t).contains(&Cause::WifiLink));
        assert_eq!(link_rung(&t), RungStatus::Bad);
    }

    /// Radios count frames a wire never would, so their lines sit higher:
    /// 2% on Wi-Fi is clean, 3% is amber, 6% is red.
    #[test]
    fn wifi_error_lines_sit_higher_than_wired() {
        let link_rung = |t: &Triage| {
            t.rungs
                .iter()
                .find(|r| r.area == Area::Link)
                .unwrap()
                .status
        };
        for (per_thousand, want) in [
            (20, RungStatus::Ok),
            (30, RungStatus::Warn),
            (60, RungStatus::Bad),
        ] {
            let mut s = healthy_state();
            s.netinfo.medium = LinkMedium::WiFi;
            s.signal.present = true;
            s.signal.rssi_dbm = -50;
            for _ in 0..10 {
                s.link_errors.record(1.0, 1000, per_thousand);
            }
            let t = evaluate(&s);
            assert_eq!(link_rung(&t), want, "{per_thousand} per thousand");
        }
    }

    fn discovered_hop(ttl: u8, addr: [u8; 4], ok: usize, lost: usize) -> TargetStat {
        let mut t = probe(&format!("hop {ttl}→1.1.1.1"), addr, ok, lost);
        t.discovered = true;
        t
    }

    /// With no monitor running, the rung reads the hop rows discovery put
    /// in the table rather than shrugging: the monitor refines the answer,
    /// it is not the only way to get one.
    #[test]
    fn isp_rung_reads_discovered_hops_without_a_monitor() {
        let isp = |t: &Triage| {
            let r = t.rungs.iter().find(|r| r.area == Area::IspPath).unwrap();
            (r.status, r.detail.clone())
        };

        // Discovery found nothing past the gateway: unknown, with the hint.
        let (status, detail) = isp(&evaluate(&healthy_state()));
        assert_eq!(status, RungStatus::Unknown);
        assert!(detail.contains("[m]"), "{detail}");

        // Three clean discovered hops: green, and honest about the source.
        let mut s = healthy_state();
        s.targets.push(discovered_hop(2, [203, 0, 113, 2], 20, 0));
        s.targets.push(discovered_hop(3, [203, 0, 113, 3], 20, 0));
        s.targets.push(discovered_hop(4, [203, 0, 113, 4], 20, 0));
        let (status, detail) = isp(&evaluate(&s));
        assert_eq!(status, RungStatus::Ok, "{detail}");
        assert!(
            detail.contains("hops 2-4") && detail.contains("worst loss 0%"),
            "{detail}"
        );
        assert!(detail.contains("[m] for every hop"), "{detail}");

        // Hop 3 answering nothing while hop 4 and the anchors answer is
        // policy, not loss: still green, counted as silent.
        let mut s = healthy_state();
        s.targets.push(discovered_hop(2, [203, 0, 113, 2], 20, 0));
        s.targets.push(discovered_hop(3, [203, 0, 113, 3], 0, 20));
        s.targets.push(discovered_hop(4, [203, 0, 113, 4], 20, 0));
        let (status, detail) = isp(&evaluate(&s));
        assert_eq!(status, RungStatus::Ok, "{detail}");
        assert!(detail.contains("1 silent"), "{detail}");

        // Hop 2 losing a fifth of its probes: red.
        let mut s = healthy_state();
        s.targets.push(discovered_hop(2, [203, 0, 113, 2], 16, 4));
        s.targets.push(discovered_hop(3, [203, 0, 113, 3], 20, 0));
        let (status, detail) = isp(&evaluate(&s));
        assert_eq!(status, RungStatus::Bad, "{detail}");
    }

    /// The v6 twins of the hop rows are a separate path: a silent v6 hop
    /// never masquerades as a silent v4 one, the range never counts twins
    /// as extra hops, and v6 loss is named as v6.
    #[test]
    fn isp_rung_grades_v4_and_v6_paths_apart() {
        let isp = |t: &Triage| {
            let r = t.rungs.iter().find(|r| r.area == Area::IspPath).unwrap();
            (r.status, r.detail.clone())
        };
        let v6_hop = |ttl: u8, last: u16, ok: usize, lost: usize| {
            let mut t = TargetStat::new(
                format!("hop {ttl}→1.1.1.1 v6"),
                IpAddr::V6(std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, last)),
            );
            t.discovered = true;
            for _ in 0..ok {
                t.record_reply(10.0);
            }
            for _ in 0..lost {
                t.record_loss();
            }
            t
        };

        // Clean v4 path; v6 hop 2 silent while v6 hop 3 answers.
        let mut s = healthy_state();
        for ttl in 2..=4u8 {
            s.targets
                .push(discovered_hop(ttl, [203, 0, 113, ttl], 20, 0));
        }
        s.targets.push(v6_hop(2, 2, 0, 20));
        s.targets.push(v6_hop(3, 3, 20, 0));
        let (status, detail) = isp(&evaluate(&s));
        assert_eq!(status, RungStatus::Ok, "{detail}");
        assert!(detail.starts_with("hops 2-4 · worst loss 0%"), "{detail}");
        assert!(!detail.contains("2-7"), "{detail}");
        assert!(detail.contains("v6 worst loss 0%, 1 silent"), "{detail}");

        // Clean v4 path, v6 hop 3 losing a fifth: red, and v6 named.
        let mut s = healthy_state();
        for ttl in 2..=4u8 {
            s.targets
                .push(discovered_hop(ttl, [203, 0, 113, ttl], 20, 0));
        }
        s.targets.push(v6_hop(2, 2, 20, 0));
        s.targets.push(v6_hop(3, 3, 16, 4));
        let (status, detail) = isp(&evaluate(&s));
        assert_eq!(status, RungStatus::Bad, "{detail}");
        assert!(detail.contains("v6 worst loss 20%"), "{detail}");
    }

    /// The "loss begins at hop N" localisation works from discovered rows
    /// too: anchors failing, hop 3 and hop 4 lossy, hop 2 clean.
    #[test]
    fn isp_hop_finding_localises_from_discovered_rows() {
        let mut s = healthy_state();
        for t in s.targets.iter_mut().filter(|t| !t.discovered) {
            for _ in 0..15 {
                t.record_loss();
            }
        }
        s.targets.push(discovered_hop(2, [203, 0, 113, 2], 20, 0));
        s.targets.push(discovered_hop(3, [203, 0, 113, 3], 10, 10));
        s.targets.push(discovered_hop(4, [203, 0, 113, 4], 10, 10));
        let t = evaluate(&s);
        let f = t
            .findings
            .iter()
            .find(|f| f.cause == Cause::IspHop)
            .unwrap();
        assert!(f.summary.contains("hop 3"), "{}", f.summary);
    }

    /// The edge knew the AS number but not the name over v4: the number
    /// still shows, and the name is borrowed from the v6 answer when that
    /// names the same AS.
    #[test]
    fn edge_operator_survives_a_missing_name() {
        use crate::app::EdgeInfo;
        let edge = |isp: &str| EdgeInfo {
            ip: "203.0.113.9".into(),
            asn: 46375,
            isp: isp.into(),
            colo: "LAX".into(),
            colo_city: "Los Angeles".into(),
            tcp_rtt_ms: Some(16.0),
        };
        let mut s = healthy_state();
        s.edge = Some(edge(""));
        let row = checks(&s).into_iter().find(|c| c.name == "edge").unwrap();
        assert!(row.detail.contains("AS46375"), "{}", row.detail);
        assert!(
            !row.detail.contains("(AS"),
            "no empty name before the number: {}",
            row.detail
        );

        s.edge6 = Some(edge("Sonic.net, LLC"));
        let row = checks(&s).into_iter().find(|c| c.name == "edge").unwrap();
        assert!(
            row.detail.contains("Sonic.net, LLC (AS46375)"),
            "{}",
            row.detail
        );
    }

    #[test]
    fn vpn_caveat_rides_along_with_any_network_finding() {
        let mut s = healthy_state();
        s.netinfo.tunnel = Some("Cloudflare WARP".into());
        s.netinfo.tunnel_iface = "utun0".into();
        for t in s.targets.iter_mut().filter(|t| !t.discovered) {
            for _ in 0..15 {
                t.record_loss();
            }
        }
        let t = evaluate(&s);
        let last = t.findings.last().unwrap();
        assert_eq!(last.cause, Cause::VpnCaveat);
        assert!(last.summary.contains("Cloudflare WARP"));

        // ...but not on a healthy connection — a VPN is not a finding by itself.
        let mut h = healthy_state();
        h.netinfo.tunnel = Some("Tailscale".into());
        assert!(evaluate(&h).findings.is_empty());
    }

    #[test]
    fn a_captive_portal_outranks_everything() {
        use crate::app::FamilyProbe;
        let mut s = healthy_state();
        // Portal blocks everything: pings dead AND http intercepted.
        for t in &mut s.targets {
            for _ in 0..15 {
                t.record_loss();
            }
        }
        s.http.provider = "Apple".into();
        s.http.v4 = FamilyProbe::Captive(Some("http://portal.cafe/login".into()));
        s.http.v6 = FamilyProbe::NotApplicable;
        let t = evaluate(&s);
        let f = &t.findings[0];
        assert_eq!(
            f.cause,
            Cause::CaptivePortal,
            "sign-in page first: {:?}",
            causes(&t)
        );
        assert_eq!(f.severity, Severity::Down);
        assert!(f.evidence.iter().any(|e| e.contains("portal.cafe")));
    }

    #[test]
    fn broken_v6_with_working_v4_is_named() {
        use crate::app::FamilyProbe;
        let mut s = healthy_state();
        s.http.v4 = FamilyProbe::Ok(38.0);
        s.http.v6 = FamilyProbe::Fail("timeout".into());
        let t = evaluate(&s);
        let f = &t.findings[0];
        assert_eq!(f.cause, Cause::Ipv6Broken);
        assert!(f.evidence[0].contains("timeout"));

        // A v4-only LAN must never produce this finding.
        let mut s = healthy_state();
        s.http.v4 = FamilyProbe::Ok(38.0);
        s.http.v6 = FamilyProbe::NotApplicable;
        assert!(evaluate(&s).findings.is_empty());
    }

    #[test]
    fn http_dead_while_ping_works_blames_a_proxy_or_firewall() {
        use crate::app::FamilyProbe;
        let mut s = healthy_state();
        s.http.v4 = FamilyProbe::Fail("connect failed".into());
        s.http.v6 = FamilyProbe::NotApplicable;
        let t = evaluate(&s);
        assert_eq!(t.findings[0].cause, Cause::HttpBlocked);

        // With the anchors ALSO dead there is no ping/http contrast — the
        // gateway/internet findings own that story instead.
        let mut s = healthy_state();
        s.http.v4 = FamilyProbe::Fail("connect failed".into());
        for t in s.targets.iter_mut().filter(|t| !t.discovered) {
            for _ in 0..15 {
                t.record_loss();
            }
        }
        assert!(!causes(&evaluate(&s)).contains(&Cause::HttpBlocked));
    }

    /// Found by the rig's DNS fault: with every resolver dead the web check
    /// fails too, because it never resolves its hostname, and that failure
    /// was read as a second fault ("proxy or firewall"). A lookup failure
    /// beside dead resolvers is the DNS finding's own evidence. Beside
    /// resolvers that answer octomon directly it is a fault on this machine's
    /// resolver path, still not a firewall's.
    #[test]
    fn a_web_check_that_never_resolved_is_not_a_blocked_web() {
        use crate::app::FamilyProbe;
        let probe = |ok: bool| {
            let mut p = crate::app::DnsProbe::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)));
            for _ in 0..10 {
                p.record(if ok { Some(9.0) } else { None });
            }
            if !ok {
                p.status = "timeout".into();
            }
            p
        };
        let mut s = healthy_state();
        s.dns = vec![probe(false)];
        s.http.v4 = FamilyProbe::Fail(crate::collectors::http::LOOKUP_FAILED.into());
        s.http.v6 = FamilyProbe::NotApplicable;
        let t = evaluate(&s);
        let c = causes(&t);
        assert_eq!(c, vec![Cause::Dns], "{c:?}");
        let dns = &t.findings[0];
        assert_eq!(dns.severity, Severity::Down);
        assert!(
            dns.evidence
                .iter()
                .any(|e| e.contains("web check could not resolve")),
            "{:?}",
            dns.evidence
        );

        // Resolvers answer octomon, the web check still cannot resolve: the
        // machine's own resolver path, named as such.
        s.dns = vec![probe(true)];
        let t = evaluate(&s);
        let c = causes(&t);
        assert!(!c.contains(&Cause::HttpBlocked), "{c:?}");
        let f = t
            .findings
            .iter()
            .find(|f| f.cause == Cause::LocalDns)
            .unwrap();
        assert_eq!(f.severity, Severity::Degraded);
        assert!(f.summary.contains("resolvers answer"), "{}", f.summary);

        // A refused connection with names resolving is still the firewall.
        s.http.v4 = FamilyProbe::Fail("connect failed".into());
        assert!(causes(&evaluate(&s)).contains(&Cause::HttpBlocked));
    }

    /// From the rig, Tailscale's MagicDNS beside a wg-quick tunnel: the
    /// first resolver in the OS order is dead (its route swallowed by the
    /// tunnel), the second answers, and the web check times out because
    /// every lookup waits on the first one's timeout. That is a DNS
    /// degradation with the web timeout as its evidence, not a firewall. The
    /// same dead resolver with the web check fine stays the footnote.
    #[test]
    fn a_dead_first_resolver_that_stalls_the_web_check_is_dns_not_a_firewall() {
        use crate::app::FamilyProbe;
        let probe = |a: IpAddr, ok: bool| {
            let mut p = crate::app::DnsProbe::new(a);
            for _ in 0..10 {
                p.record(if ok { Some(10.0) } else { None });
            }
            if !ok {
                p.status = "timeout".into();
            }
            p
        };
        // MagicDNS is CGNAT space, which counts as local: the local-resolver
        // branch, worded for the stall rather than "internet OK".
        let magic_v4: IpAddr = "100.100.100.100".parse().unwrap();
        let magic_v6: IpAddr = "fd7a:115c:a1e0::53".parse().unwrap();
        let mut s = healthy_state();
        s.netinfo.dns = vec![magic_v4.to_string(), magic_v6.to_string()];
        s.dns = vec![probe(magic_v4, false), probe(magic_v6, true)];
        s.http.v4 = FamilyProbe::Fail("timeout".into());
        s.http.v6 = FamilyProbe::NotApplicable;
        let t = evaluate(&s);
        let c = causes(&t);
        assert!(!c.contains(&Cause::HttpBlocked), "{c:?}");
        let f = t
            .findings
            .iter()
            .find(|f| f.cause == Cause::LocalDns)
            .unwrap();
        assert_eq!(f.severity, Severity::Degraded);
        assert!(f.summary.contains("asked first"), "{}", f.summary);
        assert!(
            f.evidence.iter().any(|e| e.contains("stalling")),
            "{:?}",
            f.evidence
        );

        // A public resolver first in order and dead, another answering:
        // the same stall, as a DNS finding.
        let quad9: IpAddr = "9.9.9.9".parse().unwrap();
        let cf: IpAddr = "1.1.1.1".parse().unwrap();
        s.netinfo.dns = vec![quad9.to_string(), cf.to_string()];
        s.dns = vec![probe(quad9, false), probe(cf, true)];
        let t = evaluate(&s);
        let c = causes(&t);
        assert!(!c.contains(&Cause::HttpBlocked), "{c:?}");
        let f = t.findings.iter().find(|f| f.cause == Cause::Dns).unwrap();
        assert_eq!(f.severity, Severity::Degraded);
        assert!(
            f.summary.starts_with("first DNS resolver 9.9.9.9"),
            "{}",
            f.summary
        );
        assert!(
            f.evidence
                .iter()
                .any(|e| e.contains("waits on its timeout")),
            "{:?}",
            f.evidence
        );

        // Web check fine: applications fall back fast enough, a footnote.
        s.http.v4 = FamilyProbe::Ok(40.0);
        let t = evaluate(&s);
        let f = t.findings.iter().find(|f| f.cause == Cause::Dns).unwrap();
        assert_eq!(f.severity, Severity::Info);

        // The dead resolver second in order: the OS never waits on it.
        s.netinfo.dns = vec![cf.to_string(), quad9.to_string()];
        s.http.v4 = FamilyProbe::Fail("timeout".into());
        let t = evaluate(&s);
        let f = t.findings.iter().find(|f| f.cause == Cause::Dns).unwrap();
        assert_eq!(f.severity, Severity::Info);
        // ... and the timeout is then unexplained by DNS, so the web story stands.
        assert!(causes(&t).contains(&Cause::HttpBlocked));
    }

    #[test]
    fn a_working_http_probe_unblinds_a_no_icmp_verdict() {
        use crate::app::FamilyProbe;
        let mut s = AppState::new(vec![]);
        s.icmp_error = Some("nope".into());
        assert!(insufficient_reason(&s).is_some());
        s.http.v4 = FamilyProbe::Ok(30.0);
        assert!(
            insufficient_reason(&s).is_none(),
            "HTTP proves connectivity when ICMP cannot"
        );
    }

    #[test]
    fn baseline_turns_absolute_numbers_into_vs_normal() {
        let mut s = healthy_state();
        // Gateway idle floor 5ms, now sitting at 70ms — inflated in absolute
        // terms AND way above this network's learned normal.
        let gw = s.targets.iter_mut().find(|t| t.discovered).unwrap();
        gw.reset();
        for _ in 0..5 {
            gw.record_reply(5.0);
        }
        for _ in 0..20 {
            gw.record_reply(70.0);
        }
        s.baseline = Some(crate::baseline::Baseline {
            label: "HomeNet".into(),
            name: Some("Home".into()),
            samples: 10,
            gateway_ms: Some(9.0),
            ..Default::default()
        });
        let t = evaluate(&s);
        let f = t
            .findings
            .iter()
            .find(|f| f.cause == Cause::GatewayLan)
            .expect("inflated gateway raises");
        assert!(
            f.evidence.iter().any(|e| e.contains("~9ms normal at Home")),
            "evidence names the location: {:?}",
            f.evidence
        );
        // Anchors are fine (contradiction → Weak), but the baseline agreeing
        // it is abnormal hardens that by one level.
        assert_eq!(f.confidence, Confidence::Likely);

        // An unestablished baseline (too few samples) stays silent.
        s.baseline.as_mut().unwrap().samples = 2;
        let t = evaluate(&s);
        let f = t
            .findings
            .iter()
            .find(|f| f.cause == Cause::GatewayLan)
            .unwrap();
        assert!(!f.evidence.iter().any(|e| e.contains("normal at")));
    }

    /// A network whose stored baseline couldn't be read is learned in
    /// memory, but a fold never asks for a save: the file may still hold what
    /// it had learned before, and a one-network save would write over it.
    #[test]
    fn an_unreadable_store_is_learned_but_never_saved() {
        let mut s = healthy_state();
        if let Some(earlier) = Instant::now().checked_sub(Duration::from_secs(300)) {
            s.started = earlier;
        }
        let (key, label) = crate::baseline::fingerprint(&s.netinfo).expect("fingerprintable");
        s.baseline_key = Some(key);
        s.baseline = Some(crate::baseline::Baseline {
            label,
            ..Default::default()
        });
        s.verdict.current = Verdict::Healthy;
        s.baseline_unsaved = true;

        let mut healthy_run = 59;
        let mut taint = FoldTaint::default();
        let mut last_speed = Some(0);
        let io = baseline_step(&mut s, &mut healthy_run, &mut taint, &mut last_speed);
        assert!(matches!(io, BaselineIo::None), "no save while unsaved");
        assert_eq!(s.baseline.as_ref().unwrap().samples, 1, "still learned");

        // Once the store could be read again, the next fold saves as usual.
        s.baseline_unsaved = false;
        healthy_run = 59;
        let io = baseline_step(&mut s, &mut healthy_run, &mut taint, &mut last_speed);
        assert!(matches!(io, BaselineIo::Save { .. }));
    }

    /// The anti-poisoning rule: an active finding — even a caveat — means the
    /// baseline learns nothing this minute.
    #[test]
    fn incidents_never_teach_the_baseline() {
        let mut s = healthy_state();
        if let Some(earlier) = Instant::now().checked_sub(Duration::from_secs(300)) {
            s.started = earlier;
        }
        let (key, label) = crate::baseline::fingerprint(&s.netinfo).expect("fingerprintable");
        s.baseline_key = Some(key);
        s.baseline = Some(crate::baseline::Baseline {
            label,
            ..Default::default()
        });
        s.verdict.current = Verdict::Healthy;

        let mut healthy_run = 59;
        let mut taint = FoldTaint::default();
        let mut last_speed = Some(0);
        let io = baseline_step(&mut s, &mut healthy_run, &mut taint, &mut last_speed);
        assert!(
            matches!(io, BaselineIo::Save { .. }),
            "60th healthy tick folds"
        );
        assert_eq!(s.baseline.as_ref().unwrap().samples, 1);

        // Now a finding is active: the fold that was one tick away is denied
        // and the healthy streak starts over.
        s.verdict.current = Verdict::Problems(vec![fake(Cause::GatewayLan)]);
        healthy_run = 59;
        let io = baseline_step(&mut s, &mut healthy_run, &mut taint, &mut last_speed);
        assert!(matches!(io, BaselineIo::None));
        assert_eq!(healthy_run, 0, "the streak resets");
        assert_eq!(s.baseline.as_ref().unwrap().samples, 1, "nothing learned");
    }

    #[test]
    fn insufficient_until_warmed_up_and_sampled() {
        let s = AppState::new(vec![]);
        assert!(insufficient_reason(&s).is_some(), "no samples yet");

        let mut s = healthy_state();
        assert!(insufficient_reason(&s).is_some(), "not warmed up yet");
        if let Some(earlier) = Instant::now().checked_sub(Duration::from_secs(60)) {
            s.started = earlier;
            assert!(insufficient_reason(&s).is_none());
        }

        s.icmp_error = Some("nope".into());
        let reason = insufficient_reason(&s).expect("no ICMP means no verdict");
        assert!(reason.contains("ICMP"));
    }

    fn fake(cause: Cause) -> Finding {
        Finding {
            cause,
            severity: Severity::Degraded,
            confidence: Confidence::Likely,
            summary: "x".into(),
            evidence: vec![],
            subject: String::new(),
            symptom: false,
            since: None,
        }
    }

    /// The context itself: the most recent attachment change inside the
    /// window, then octomon's own speed test, then nothing.
    #[test]
    fn onset_context_names_a_container_that_just_started() {
        let mut s = AppState::new(vec![]);
        assert_eq!(onset_context(&s), None);
        s.events.push_back(crate::app::EventItem {
            at: chrono::Utc::now().timestamp() - 5,
            severity: Severity::Info,
            category: crate::app::EventCategory::Container,
            message: "octo_ul (docker) started".into(),
        });
        assert_eq!(
            onset_context(&s).as_deref(),
            Some("5s after container octo_ul (docker) started")
        );
        // Too old to be the onset.
        s.events.clear();
        s.events.push_back(crate::app::EventItem {
            at: chrono::Utc::now().timestamp() - 600,
            severity: Severity::Info,
            category: crate::app::EventCategory::Container,
            message: "octo_ul (docker) started".into(),
        });
        assert_eq!(onset_context(&s), None);
    }

    #[test]
    fn onset_context_names_the_nearest_change() {
        use crate::app::{NetChange, NetChangeKind};
        let mut s = AppState::new(vec![]);
        let now = chrono::Utc::now().timestamp();
        let change = |at: i64, kind: NetChangeKind| NetChange {
            at,
            kind,
            iface: "en0".into(),
            summary: String::new(),
            detail: vec![],
        };

        assert_eq!(onset_context(&s), None, "a quiet session invents nothing");

        // Old news is not context.
        s.net_history
            .push_back(change(now - 600, NetChangeKind::WifiJoined));
        assert_eq!(onset_context(&s), None);

        s.net_history
            .push_back(change(now - 3, NetChangeKind::WifiRoamed));
        assert_eq!(onset_context(&s).as_deref(), Some("3s after a Wi-Fi roam"));

        // The newest change wins, and one landing this very second reads as
        // simultaneous rather than as "0s after".
        s.net_history.push_back(change(now, NetChangeKind::VpnUp));
        assert_eq!(
            onset_context(&s).as_deref(),
            Some("just after the VPN came up")
        );

        // Recognising the location is octomon noticing something, not the
        // network moving: it happens seconds after every start, and would
        // otherwise be stamped on half the findings a session ever raises.
        s.net_history.clear();
        s.net_history
            .push_back(change(now - 2, NetChangeKind::LocationKnown));
        assert_eq!(onset_context(&s), None);

        // With nothing on the network's side, octomon's own load is the
        // honest caveat.
        s.net_history.clear();
        s.speedtest.status = crate::app::SpeedStatus::Running;
        assert_eq!(onset_context(&s).as_deref(), Some("during a speed test"));
    }

    /// A finding that raises seconds after the network moved says so, and
    /// keeps saying so for as long as it stands: the roam that explains it is
    /// long gone from the eye by the time anyone reads the finding.
    #[test]
    fn a_raise_records_what_had_just_changed() {
        let mut vs = VerdictState::default();
        let now = Instant::now();
        let with = Triage {
            rungs: vec![],
            performance: None,
            checks: vec![],
            findings: vec![fake(Cause::GatewayLan)],
        };
        let context = Some("3s after wifi roam".to_string());
        let mut raised = None;
        for _ in 0..4 {
            if let Some(t) = vs
                .ingest(with.clone(), None, now, context.clone())
                .into_iter()
                .find(|t| t.raised)
            {
                raised = Some(t);
            }
        }
        let raised = raised.expect("the finding raises");
        assert_eq!(raised.onset.as_deref(), Some("3s after wifi roam"));

        // And it rides along as evidence, so the analysis overlay and the
        // doctor report show it without knowing what an onset is.
        let Verdict::Problems(findings) = &vs.current else {
            panic!("expected an active finding");
        };
        assert!(
            findings[0]
                .evidence
                .iter()
                .any(|e| e == "started 3s after wifi roam"),
            "evidence: {:?}",
            findings[0].evidence
        );

        // A quiet network attaches nothing rather than reaching for a
        // coincidence.
        let mut vs = VerdictState::default();
        for _ in 0..4 {
            for t in vs.ingest(with.clone(), None, now, None) {
                assert!(t.onset.is_none());
            }
        }
        let Verdict::Problems(findings) = &vs.current else {
            panic!("expected an active finding");
        };
        assert!(findings[0].evidence.is_empty());
    }

    #[test]
    fn findings_raise_on_four_of_six_ticks_and_clear_after_eight_quiet() {
        let mut vs = VerdictState::default();
        let now = Instant::now();
        let with = Triage {
            rungs: vec![],
            performance: None,
            checks: vec![],
            findings: vec![fake(Cause::GatewayLan)],
        };
        let without = Triage::default();

        for _ in 0..3 {
            vs.ingest(with.clone(), None, now, None);
            assert!(
                matches!(vs.current, Verdict::Healthy),
                "3 hits must not raise"
            );
        }
        let transitions = vs.ingest(with.clone(), None, now, None);
        assert!(matches!(vs.current, Verdict::Problems(_)), "4th hit raises");
        assert!(transitions.iter().any(|t| t.raised));

        for i in 0..7 {
            vs.ingest(without.clone(), None, now, None);
            assert!(
                matches!(vs.current, Verdict::Problems(_)),
                "still active after {} quiet ticks",
                i + 1
            );
        }
        let transitions = vs.ingest(without.clone(), None, now, None);
        assert!(
            matches!(vs.current, Verdict::Healthy),
            "8th quiet tick clears"
        );
        // Off the footer at once, but the timeline entry waits out the flap
        // grace in case it comes straight back.
        assert!(
            transitions.iter().all(|t| t.raised),
            "clear is held, not emitted yet"
        );
        let later = now + Duration::from_secs(th::FLAP_GRACE_SECS + 1);
        let transitions = vs.ingest(without.clone(), None, later, None);
        let cleared = transitions.iter().find(|t| !t.raised).unwrap();
        assert!(cleared.after.is_some(), "clears carry the active duration");
    }

    /// The Quad9 lesson: 10% loss to one anchor flapped every half minute,
    /// filling the timeline with ▲/✓ pairs. A finding that comes back within
    /// the grace is the same episode — one raise entry, one clear entry, with
    /// the duration spanning the whole thing.
    #[test]
    fn a_finding_that_flaps_within_the_grace_is_one_episode() {
        let mut vs = VerdictState::default();
        let t0 = Instant::now();
        let with = Triage {
            rungs: vec![],
            performance: None,
            checks: vec![],
            findings: vec![fake(Cause::SingleDestination)],
        };
        let without = Triage::default();
        let mut raises = 0;
        let mut clears = 0;
        let mut count = |ts: Vec<Transition>| {
            for t in ts {
                if t.raised { raises += 1 } else { clears += 1 }
            }
        };
        let mut now = t0;
        // Three cycles of: present 6 ticks, absent 12 ticks (past CLEAR_TICKS),
        // 30 s apart in wall time.
        for _ in 0..3 {
            for _ in 0..6 {
                count(vs.ingest(with.clone(), None, now, None));
            }
            for _ in 0..12 {
                now += Duration::from_secs(1);
                count(vs.ingest(without.clone(), None, now, None));
            }
            now += Duration::from_secs(12);
        }
        assert_eq!(raises, 1, "one raise for the whole flapping episode");
        assert_eq!(clears, 0, "no clear while it keeps coming back");
        // Silence beyond the grace: the one clear, spanning the episode.
        now += Duration::from_secs(th::FLAP_GRACE_SECS + 1);
        let ts = vs.ingest(without.clone(), None, now, None);
        let cleared = ts.iter().find(|t| !t.raised).expect("the final clear");
        assert!(
            cleared.after.unwrap() >= Duration::from_secs(50),
            "{:?}",
            cleared.after
        );
    }

    /// The bug from live testing: Wi-Fi off showed "25% loss" on the timeline
    /// but never the escalation to "unresponsive (100%)" — an active finding
    /// getting worse must land as its own transition.
    #[test]
    fn severity_escalation_of_an_active_finding_is_a_new_transition() {
        let mut vs = VerdictState::default();
        let now = Instant::now();
        let degraded = Triage {
            rungs: vec![],
            performance: None,
            checks: vec![],
            findings: vec![fake(Cause::GatewayLan)],
        };
        for _ in 0..4 {
            vs.ingest(degraded.clone(), None, now, None);
        }
        assert!(matches!(vs.current, Verdict::Problems(_)));

        let mut worse = fake(Cause::GatewayLan);
        worse.severity = Severity::Down;
        worse.summary = "gateway unresponsive (100% loss)".into();
        let t = vs.ingest(
            Triage {
                rungs: vec![],
                performance: None,
                checks: vec![],
                findings: vec![worse.clone()],
            },
            None,
            now,
            None,
        );
        let esc = t.iter().find(|t| t.raised).expect("escalation transition");
        assert_eq!(esc.finding.severity, Severity::Down);
        assert!(esc.finding.summary.contains("100%"));

        // Same severity again: no repeat spam.
        let t = vs.ingest(
            Triage {
                rungs: vec![],
                performance: None,
                checks: vec![],
                findings: vec![worse],
            },
            None,
            now,
            None,
        );
        assert!(t.is_empty());
    }

    #[test]
    fn a_single_blip_never_raises() {
        let mut vs = VerdictState::default();
        let now = Instant::now();
        let with = Triage {
            rungs: vec![],
            performance: None,
            checks: vec![],
            findings: vec![fake(Cause::WideInternet)],
        };
        for _ in 0..3 {
            vs.ingest(with.clone(), None, now, None);
            for _ in 0..6 {
                vs.ingest(Triage::default(), None, now, None);
            }
        }
        assert!(matches!(vs.current, Verdict::Healthy));
    }

    #[test]
    fn render_text_carries_the_ladder_and_the_evidence() {
        let mut s = healthy_state();
        let out = render_text(&evaluate(&s), None);
        assert!(out.starts_with("== ANALYSIS =="));
        assert!(out.contains("✓ gateway"));
        assert!(
            out.contains("? ISP path"),
            "unmeasured stays a question mark"
        );
        assert!(out.contains("no findings"));

        for t in &mut s.targets {
            for _ in 0..15 {
                t.record_loss();
            }
        }
        let out = render_text(&evaluate(&s), None);
        assert!(out.contains("▲ gateway unresponsive"));
        // Confidence words stay internal; the evidence makes the case.
        assert!(!out.contains("— strong"));
        assert!(out.contains("% loss, last"), "evidence lines included");

        let out = render_text(
            &Triage::default(),
            Some("ICMP unavailable — cannot measure"),
        );
        assert!(out.contains("ICMP unavailable"));
    }

    #[test]
    fn exit_codes_separate_healthy_broken_and_unmeasurable() {
        let healthy = evaluate(&healthy_state());
        assert_eq!(exit_code(&healthy, false), 0);
        assert_eq!(exit_code(&healthy, true), 3, "insufficient wins");

        let mut s = healthy_state();
        for t in &mut s.targets {
            for _ in 0..15 {
                t.record_loss();
            }
        }
        assert_eq!(exit_code(&evaluate(&s), false), 1);

        // Info-class notes (busy CPU) are not failures.
        let mut s = healthy_state();
        s.vitals.cpu_pct = 97.0;
        s.vitals.cores = vec![97.0; 8];
        let t = evaluate(&s);
        assert!(!t.findings.is_empty());
        assert_eq!(exit_code(&t, false), 0);
    }

    #[test]
    fn insufficient_overrides_everything() {
        let mut vs = VerdictState::default();
        let now = Instant::now();
        let out = vs.ingest(Triage::default(), Some("measuring…".into()), now, None);
        assert!(out.is_empty());
        assert!(matches!(vs.current, Verdict::Insufficient(_)));
    }

    /// The plane-Wi-Fi state: everything ICMP reads dead or dying.
    fn icmp_wall() -> AppState {
        let mut s = healthy_state();
        for t in &mut s.targets {
            for _ in 0..15 {
                t.record_loss();
            }
        }
        s
    }

    #[test]
    fn all_targets_down_never_reads_all_reachable() {
        // The destinations rung answers "which targets are the odd ones out";
        // with every target down the honest answer is "none reachable", not
        // the vacuous "all targets reachable" it used to fall through to.
        let t = evaluate(&icmp_wall());
        let rung = t
            .rungs
            .iter()
            .find(|r| r.area == Area::Destinations)
            .unwrap();
        assert_eq!(rung.status, RungStatus::Bad);
        assert!(
            !rung.detail.contains("all targets reachable"),
            "got: {}",
            rung.detail
        );
        assert!(
            rung.detail.contains("none reachable"),
            "got: {}",
            rung.detail
        );
    }

    /// The plane: every target loses a lot of pings but not all of them.
    fn lossy_wall() -> AppState {
        let mut s = healthy_state();
        for t in &mut s.targets {
            for i in 0..20 {
                if i % 5 < 3 {
                    t.record_loss();
                } else {
                    t.record_reply(120.0);
                }
            }
        }
        s
    }

    #[test]
    fn an_icmp_blackhole_at_a_normally_clean_location_is_a_note_not_an_outage() {
        // Found by the VPN rig's fault client: with a learned normal saying
        // pings are always answered here, the same blackhole (every ping
        // lost, web and tcp :443 fine) came out as "gateway unresponsive",
        // Down, exit 1 — while the ladder itself said ICMP was blocked and
        // web traffic crossed the gateway. Nothing that lets the web through
        // is an outage; what the clean normal adds is that the silence is
        // new, so it is worth one note.
        let mut s = healthy_state();
        for t in &mut s.targets {
            for _ in 0..th::RECENT {
                t.record_loss();
            }
        }
        s.http.v4 = crate::app::FamilyProbe::Ok(2.0);
        s.baseline = Some(crate::baseline::Baseline {
            samples: crate::baseline::MIN_SAMPLES,
            anchor_loss_pct: Some(0.0),
            gateway_loss_pct: Some(0.0),
            ..Default::default()
        });
        assert!(icmp_blackholed(&s));
        let t = evaluate(&s);
        assert!(
            t.findings.iter().all(|f| f.severity == Severity::Info),
            "got: {:?}",
            t.findings
                .iter()
                .map(|f| (f.cause, f.severity, f.summary.clone()))
                .collect::<Vec<_>>()
        );
        let note = t
            .findings
            .iter()
            .find(|f| f.cause == Cause::GatewayLan)
            .expect("a note that pings stopped being answered");
        assert!(note.summary.contains("pings stopped"), "{}", note.summary);
        assert_eq!(exit_code(&t, false), 0);
    }

    #[test]
    fn latency_far_above_the_learned_normal_is_inflated_even_when_the_session_floor_is_not() {
        // Found by the VPN rig's fault client: +250 ms on every path, in a
        // session that *started* that way. The session floor is the slow
        // state, so nothing was ever "inflated" against it, and a gateway at
        // 272 ms sat green beside "~0 ms normal here". The learned normal
        // is the second floor; against it this is the access link, and the
        // summary says what it compared with.
        let slow = |label: &str, addr: [u8; 4]| {
            let mut t = TargetStat::new(label.into(), IpAddr::V4(Ipv4Addr::from(addr)));
            for _ in 0..30 {
                t.record_reply(270.0);
            }
            t
        };
        let mut s = AppState::new(vec![
            slow("Cloudflare", [1, 1, 1, 1]),
            slow("Google", [8, 8, 8, 8]),
            slow("Quad9", [9, 9, 9, 9]),
        ]);
        let mut gw = slow("gateway", [192, 168, 1, 1]);
        gw.discovered = true;
        s.targets.push(gw);
        s.netinfo.gateway_ip = "192.168.1.1".into();
        s.vitals.cores = vec![10.0; 8];
        s.vitals.cpu_pct = 12.0;

        // First visit: 270 ms everywhere could be a satellite link. Nothing
        // to compare with, nothing claimed.
        let t = evaluate(&s);
        assert!(
            !causes(&t).contains(&Cause::GatewayLan),
            "got: {:?}",
            causes(&t)
        );

        // The location's normal: a wired LAN at a fraction of a millisecond,
        // the internet at 17 ms.
        s.baseline = Some(crate::baseline::Baseline {
            samples: crate::baseline::MIN_SAMPLES,
            gateway_ms: Some(0.03),
            anchor_ms: Some(17.0),
            anchor_loss_pct: Some(0.0),
            gateway_loss_pct: Some(0.0),
            ..Default::default()
        });
        let t = evaluate(&s);
        let f = t
            .findings
            .iter()
            .find(|f| f.cause == Cause::GatewayLan)
            .unwrap_or_else(|| panic!("expected an access-link finding, got {:?}", causes(&t)));
        assert_eq!(f.severity, Severity::Degraded);
        assert!(f.summary.contains("access link congested"), "{}", f.summary);
        assert!(f.summary.contains("normal here"), "{}", f.summary);
        let gw_rung = t.rungs.iter().find(|r| r.area == Area::Gateway).unwrap();
        assert_eq!(gw_rung.status, RungStatus::Warn, "{}", gw_rung.detail);
    }

    #[test]
    fn an_icmp_blackhole_with_a_working_web_check_is_not_degraded() {
        // Azure: every ping unanswered, the web fine. That is ICMP policy,
        // not heavy loss — "degraded but usable" would promise stalls the
        // TCP series shows no sign of, and paint the session bar yellow for
        // the machine's whole life. The ping-driven claims are void here.
        let mut s = healthy_state();
        for t in &mut s.targets {
            for _ in 0..th::RECENT {
                t.record_loss();
            }
        }
        s.http.v4 = crate::app::FamilyProbe::Ok(2.0);
        assert!(icmp_blackholed(&s));
        let t = evaluate(&s);
        assert!(t.findings.is_empty(), "got: {:?}", causes(&t));
        // The ladder says "not measurable", never red, under a healthy
        // headline — and not "web traffic still flows" either, which is the
        // partial-loss wording.
        let rung = |a: Area| t.rungs.iter().find(|r| r.area == a).unwrap();
        assert_eq!(rung(Area::Gateway).status, RungStatus::Unknown);
        assert!(
            rung(Area::Gateway)
                .detail
                .contains("blocked on this network")
        );
        assert_eq!(rung(Area::Internet).status, RungStatus::Unknown);
        assert_eq!(rung(Area::Destinations).status, RungStatus::Unknown);

        // Once the TCP connect series has samples it carries the judgement.
        for t in s.targets.iter_mut().filter(|t| !t.discovered) {
            for _ in 0..20 {
                t.tcp.record_reply(12.0);
            }
        }
        let t = evaluate(&s);
        assert!(t.findings.is_empty());
        let rung = |a: Area| t.rungs.iter().find(|r| r.area == a).unwrap();
        assert_eq!(rung(Area::Internet).status, RungStatus::Ok);
        assert!(rung(Area::Internet).detail.contains("tcp :443"));
        assert_eq!(rung(Area::Destinations).status, RungStatus::Ok);

        // One anchor failing its handshakes is the odd one out, over TCP.
        let q = s.targets.iter_mut().find(|t| t.label == "Quad9").unwrap();
        for _ in 0..6 {
            q.tcp.record_loss();
        }
        let t = evaluate(&s);
        let rung = |a: Area| t.rungs.iter().find(|r| r.area == a).unwrap();
        assert_eq!(rung(Area::Destinations).status, RungStatus::Warn);
        assert!(rung(Area::Destinations).detail.contains("Quad9"));
    }

    /// Everything the web needs failing at once: the web check, tcp :443 to
    /// every anchor, and pings too — the state that reads as a dead internet.
    fn dark_web() -> AppState {
        let mut s = healthy_state();
        for t in &mut s.targets {
            for _ in 0..th::RECENT {
                t.record_loss();
                if !t.discovered {
                    t.tcp.record_loss();
                }
            }
        }
        s.http.v4 = crate::app::FamilyProbe::Fail("connect failed".into());
        s.http.v6 = crate::app::FamilyProbe::NotApplicable;
        s
    }

    /// An egress monitor that has run, with the named rows getting through.
    fn monitor_with(open: &[&str]) -> crate::collectors::egress::Monitor {
        use crate::collectors::egress::{Monitor, MonitorRow, Outcome, default_monitor_checks};
        let rows = default_monitor_checks()
            .into_iter()
            .map(|c| {
                let is_open = open.contains(&c.name.as_str());
                let mut series = crate::app::Series::default();
                for _ in 0..4 {
                    if is_open {
                        series.record_reply(40.0);
                    } else {
                        series.record_loss();
                    }
                }
                MonitorRow {
                    check: c,
                    addr: None,
                    series,
                    last: if is_open {
                        Outcome::Open(40.0)
                    } else {
                        Outcome::Blocked
                    },
                }
            })
            .collect();
        Monitor {
            rows,
            started: Instant::now(),
            active: true,
            stopped: None,
            rounds: 4,
        }
    }

    /// The windowed stats describe the window: during heavy loss the few
    /// replies inside it are the distribution, not a reach back through
    /// minutes of history for enough successes to fill the count.
    #[test]
    fn stats_are_windowed_by_probes_not_by_successes() {
        let mut t = probe("x", [10, 0, 0, 1], 40, 0); // 40 replies at 10 ms
        for i in 0..20 {
            if i % 4 == 0 {
                t.record_reply(100.0);
                t.tcp.record_reply(100.0);
            } else {
                t.record_loss();
                t.tcp.record_loss();
            }
        }
        // 20-probe window: five replies at 100 ms and fifteen losses.
        assert_eq!(t.stats(20).mean, Some(100.0));
        assert_eq!(t.stats(20).max, Some(100.0));
        assert_eq!(t.recent_loss_pct(20), 75.0);
        // The TCP series mirrors it.
        assert_eq!(t.tcp.stats(20).mean, Some(100.0));
        // A wider window still reaches the old replies, as it should.
        assert!(t.stats(60).mean.unwrap() < 30.0);
        // No reply at all inside the window: nothing to describe.
        for _ in 0..20 {
            t.record_loss();
        }
        assert!(t.stats(20).mean.is_none());
        assert!(t.stats_stale(20));
    }

    #[test]
    fn a_dark_web_is_an_outage_until_something_proves_the_path_up() {
        use crate::app::FamilyProbe;
        let s = dark_web();
        assert!(web_dark(&s));
        let t = evaluate(&s);
        assert!(!causes(&t).contains(&Cause::WebFiltered));
        assert!(
            t.findings.iter().any(|f| f.severity == Severity::Down),
            "{:?}",
            causes(&t)
        );
        // The web check answering ends the *whole-web* dark but not the
        // HTTPS one: port 80 answering says nothing about 443. A sign-in
        // page ends both, being its own finding.
        let mut ok = dark_web();
        ok.http.v4 = FamilyProbe::Ok(30.0);
        assert!(!web_dark(&ok));
        assert!(https_dark(&ok));
        let mut captive = dark_web();
        captive.http.v4 = FamilyProbe::Captive(None);
        assert!(!web_dark(&captive));
        assert!(!https_dark(&captive));
        // And 443 answering somewhere is not dark either.
        let mut tcp_ok = dark_web();
        for _ in 0..th::RECENT {
            tcp_ok.targets[0].tcp.record_reply(20.0);
        }
        assert!(!web_dark(&tcp_ok));
    }

    /// The field case that started this: a 443-only block. Pings answer,
    /// the plain-HTTP connectivity check answers, every tcp :443 handshake
    /// fails — and every rung used to read green.
    #[test]
    fn a_443_only_block_is_https_blocked_not_healthy() {
        use crate::app::FamilyProbe;
        let mut s = healthy_state();
        for t in s.targets.iter_mut().filter(|t| !t.discovered) {
            for _ in 0..th::RECENT {
                t.tcp.record_loss();
            }
        }
        s.http.v4 = FamilyProbe::Ok(146.0);
        assert!(https_dark(&s));
        assert!(!web_dark(&s));
        let t = evaluate(&s);
        let f = &t.findings[0];
        assert_eq!(f.cause, Cause::WebFiltered, "{:?}", causes(&t));
        assert_eq!(f.severity, Severity::Degraded);
        assert_eq!(
            f.summary,
            "HTTPS blocked on this network — port 80 still answers, port 443 does not"
        );
        assert!(
            f.evidence.iter().any(|e| e.contains("port 80 is open")),
            "{:?}",
            f.evidence
        );
        let rung = |a: Area| t.rungs.iter().find(|r| r.area == a).unwrap();
        // Pings are fine and say so; the web rung carries the 443 story.
        assert_eq!(rung(Area::Internet).status, RungStatus::Ok);
        assert_eq!(rung(Area::Http).status, RungStatus::Warn);
        assert!(rung(Area::Http).detail.contains("tcp :443"));
        assert_eq!(rung(Area::Destinations).status, RungStatus::Warn);
        assert!(rung(Area::Destinations).detail.contains("handshake"));

        // With the monitor's port-80 row open the wording names the ports.
        s.egress_monitor = Some(monitor_with(&["HTTP", "SSH", "NTP", "DNS"]));
        let t = evaluate(&s);
        assert_eq!(
            t.findings[0].summary,
            "HTTPS blocked on this network — HTTP, SSH, NTP and DNS get out; QUIC blocked"
        );

        // The same block on an ICMP-blackholed network is not "healthy,
        // judged on web and DNS": 443 is dead and the finding stands.
        for t in s.targets.iter_mut().filter(|t| !t.discovered) {
            for _ in 0..th::RECENT {
                t.record_loss();
            }
        }
        assert!(icmp_blackholed(&s));
        let t = evaluate(&s);
        assert_eq!(t.findings[0].cause, Cause::WebFiltered, "{:?}", causes(&t));
        assert_eq!(auto_family(&s), crate::app::ProbeFamily::Egress);
    }

    /// The anchors' v6 twins are a second witness to IPv6: all of them dead
    /// while v4 answers is the break even before the web check over v6 has
    /// run; all answering is "works end to end"; and the web answering
    /// over v6 overrules dead pings as ICMPv6 policy.
    #[test]
    fn the_anchors_v6_twins_judge_ipv6_end_to_end() {
        use crate::app::FamilyProbe;
        use std::net::Ipv6Addr;
        let mut s = healthy_state();
        s.netinfo.ipv6 = vec!["2001:db8:1::10/64".into()];
        s.http.v4 = FamilyProbe::Ok(38.0);
        s.http.v6 = FamilyProbe::NotRun;
        for (label, v6) in [
            ("Cloudflare v6", "2606:4700:4700::1111"),
            ("Google v6", "2001:4860:4860::8888"),
            ("Quad9 v6", "2620:fe::fe"),
        ] {
            let mut t = TargetStat::new(label.into(), IpAddr::V6(v6.parse::<Ipv6Addr>().unwrap()));
            t.discovered = true;
            assert!(t.is_v6_anchor());
            for _ in 0..20 {
                t.record_loss();
            }
            s.targets.push(t);
        }
        let t = evaluate(&s);
        let f = t
            .findings
            .iter()
            .find(|f| f.cause == Cause::Ipv6Broken)
            .expect("dead v6 pings alone name the break: {causes}");
        assert!(
            f.evidence[0].contains("IPv6 anchors unanswered"),
            "{:?}",
            f.evidence
        );
        let row = |t: &Triage| t.checks.iter().find(|c| c.name == "IPv6").unwrap().clone();
        assert_eq!(row(&t).status, RungStatus::Bad);
        assert!(row(&t).detail.contains("no route"), "{}", row(&t).detail);
        // The v4 consensus never counts them: the internet rung stays green.
        let internet = t.rungs.iter().find(|r| r.area == Area::Internet).unwrap();
        assert_eq!(internet.status, RungStatus::Ok);
        assert!(
            internet.detail.starts_with("3 anchors"),
            "{}",
            internet.detail
        );

        // The web answering over v6 while pings do not: filtered, not broken.
        s.http.v6 = FamilyProbe::Ok(41.0);
        let t = evaluate(&s);
        assert!(!causes(&t).contains(&Cause::Ipv6Broken));
        assert_eq!(row(&t).status, RungStatus::Warn);
        assert!(row(&t).detail.contains("ICMPv6 filtered"));

        // Twins answering: works end to end.
        for t in s.targets.iter_mut().filter(|t| t.is_v6_anchor()) {
            for _ in 0..20 {
                t.record_reply(22.0);
            }
        }
        let t = evaluate(&s);
        assert!(!causes(&t).contains(&Cause::Ipv6Broken));
        assert_eq!(row(&t).status, RungStatus::Ok);
        assert!(
            row(&t).detail.starts_with("works end to end"),
            "{}",
            row(&t).detail
        );

        // No global address: v4 only, and nothing to judge.
        s.netinfo.ipv6 = vec!["fe80::1/64".into()];
        let t = evaluate(&s);
        assert!(row(&t).detail.contains("v4 only"));
    }

    /// The v6 router is the hop that localises a break: dead twins with a
    /// dead router is "at the router"; dead twins behind a router that
    /// answers is "beyond the router".
    #[test]
    fn the_v6_gateway_localises_an_ipv6_break() {
        use crate::app::FamilyProbe;
        use std::net::Ipv6Addr;
        let mut s = healthy_state();
        s.netinfo.ipv6 = vec!["2001:db8:1::10/64".into()];
        s.netinfo.gateway_ipv6 = "fe80::1".into();
        s.http.v4 = FamilyProbe::Ok(38.0);
        s.http.v6 = FamilyProbe::Fail("timeout".into());
        let mut twin = TargetStat::new(
            "Cloudflare v6".into(),
            IpAddr::V6("2606:4700:4700::1111".parse::<Ipv6Addr>().unwrap()),
        );
        twin.discovered = true;
        let mut gw6 = TargetStat::new(
            crate::app::V6_GATEWAY_LABEL.into(),
            IpAddr::V6("fe80::1".parse::<Ipv6Addr>().unwrap()),
        );
        gw6.discovered = true;
        assert!(gw6.is_v6_gateway() && !gw6.is_v6_anchor() && gw6.is_v6_twin());
        // A v6 path hop is a twin (grouped under its v4 hop) but never an
        // anchor: routers deprioritise ICMP and must not vote on v6 health.
        let mut hop6 = TargetStat::new(
            "hop 2→1.1.1.1 v6".into(),
            IpAddr::V6("2001:db8:5::1".parse::<Ipv6Addr>().unwrap()),
        );
        hop6.discovered = true;
        assert!(hop6.is_v6_twin() && hop6.is_path_hop() && !hop6.is_v6_anchor());
        assert_eq!(hop6.hop_ttl(), Some(2));
        for _ in 0..20 {
            twin.record_loss();
            gw6.record_loss();
        }
        s.targets.push(twin);
        s.targets.push(gw6);
        let t = evaluate(&s);
        let f = t
            .findings
            .iter()
            .find(|f| f.cause == Cause::Ipv6Broken)
            .unwrap();
        assert!(f.summary.contains("at the router"), "{}", f.summary);
        let ipv6 = t.checks.iter().find(|c| c.name == "IPv6").unwrap();
        assert!(
            ipv6.detail.contains("router fe80::1 unanswered"),
            "{}",
            ipv6.detail
        );

        // The router answering moves the break beyond it.
        for t in s.targets.iter_mut().filter(|t| t.is_v6_gateway()) {
            for _ in 0..20 {
                t.record_reply(1.5);
            }
        }
        let t = evaluate(&s);
        let f = t
            .findings
            .iter()
            .find(|f| f.cause == Cause::Ipv6Broken)
            .unwrap();
        assert!(f.summary.contains("beyond the router"), "{}", f.summary);
        // And the gateway row is still the v4 one.
        assert_eq!(
            gateway_target(&s).map(|g| g.label.as_str()),
            Some("gateway")
        );
    }

    /// Silence at every size from the MTU probe is not a black hole: its
    /// port may be filtered. Reads "not judged", never a finding.
    #[test]
    fn an_mtu_probe_answered_at_no_size_is_not_a_black_hole() {
        let mut s = healthy_state();
        s.pmtu = Some(crate::app::PmtuResult {
            target: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            iface_mtu: Some(1500),
            path_mtu: None,
            blackhole: false,
            pmtud_works: false,
        });
        let t = evaluate(&s);
        assert!(!causes(&t).contains(&Cause::PathMtu));
        let row = t.checks.iter().find(|c| c.name == "path MTU").unwrap();
        assert_eq!(row.status, RungStatus::Unknown);
        assert!(
            row.detail.contains("nothing answered at any size"),
            "{}",
            row.detail
        );
    }

    #[test]
    fn a_reference_resolver_answering_turns_a_dark_web_into_a_filter() {
        let mut s = dark_web();
        // One reference dead, one answering: one is enough — a provider's
        // bad day is not a network fact, and the path is provably up.
        let mut dead = crate::app::DnsProbe::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
        dead.reference = true;
        let mut alive = crate::app::DnsProbe::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)));
        alive.reference = true;
        for _ in 0..5 {
            dead.record(None);
            alive.record(Some(12.0));
        }
        s.dns.push(dead);
        s.dns.push(alive);
        let t = evaluate(&s);
        let f = &t.findings[0];
        assert_eq!(f.cause, Cause::WebFiltered, "{:?}", causes(&t));
        assert_eq!(f.severity, Severity::Degraded);
        assert!(f.summary.contains("8.8.8.8"), "got: {}", f.summary);
        assert!(
            t.findings.iter().all(|f| f.severity < Severity::Down),
            "outage claims survived: {:?}",
            causes(&t)
        );
        let rung = |a: Area| t.rungs.iter().find(|r| r.area == a).unwrap();
        assert_eq!(rung(Area::Internet).status, RungStatus::Warn);
        assert!(rung(Area::Internet).detail.contains("probing other ports"));
        assert_eq!(rung(Area::Gateway).status, RungStatus::Unknown);
        assert_eq!(
            session_state(&Verdict::Problems(t.findings.clone())),
            crate::session::SessionState::Degraded
        );
        // Both references dead: nothing proves the path, the outage stands.
        for p in s.dns.iter_mut() {
            for _ in 0..5 {
                p.record(None);
            }
        }
        let t = evaluate(&s);
        assert!(!causes(&t).contains(&Cause::WebFiltered));
    }

    #[test]
    fn the_egress_monitor_names_what_gets_out() {
        let mut s = dark_web();
        s.egress_monitor = Some(monitor_with(&["SSH", "NTP", "DNS"]));
        let t = evaluate(&s);
        let f = &t.findings[0];
        assert_eq!(f.cause, Cause::WebFiltered, "{:?}", causes(&t));
        assert_eq!(
            f.summary,
            "web blocked on this network — SSH, NTP and DNS get out; HTTP and QUIC blocked"
        );
        assert_eq!(f.confidence, Confidence::Strong);
        assert!(
            f.evidence
                .iter()
                .any(|e| e.contains("github.com:22") && e.contains("open 40ms")),
            "{:?}",
            f.evidence
        );
        let rung = |a: Area| t.rungs.iter().find(|r| r.area == a).unwrap();
        assert_eq!(rung(Area::Internet).status, RungStatus::Warn);
        assert!(rung(Area::Internet).detail.contains("3 of 5"));
        let egress = t
            .checks
            .iter()
            .find(|c| c.name == "egress")
            .expect("egress row");
        assert_eq!(egress.status, RungStatus::Ok);
        assert!(
            egress.detail.contains("3 of 5 get out"),
            "{}",
            egress.detail
        );
        let p = t.performance.expect("graded on the egress series");
        assert!(p.detail.contains("(egress)"), "{}", p.detail);

        // Port 80 open with 443 dead is the inspecting filter's signature.
        s.egress_monitor = Some(monitor_with(&["HTTP", "DNS"]));
        let t = evaluate(&s);
        assert!(
            t.findings[0].summary.starts_with("HTTPS blocked"),
            "{}",
            t.findings[0].summary
        );

        // Nothing gets out and no reference answers: a real outage.
        s.egress_monitor = Some(monitor_with(&[]));
        let t = evaluate(&s);
        assert!(!causes(&t).contains(&Cause::WebFiltered));
        assert!(t.findings.iter().any(|f| f.severity == Severity::Down));
        let egress = t.checks.iter().find(|c| c.name == "egress").unwrap();
        assert_eq!(egress.status, RungStatus::Warn);

        // While the monitor runs, the quality table opens on its rows.
        assert_eq!(auto_family(&s), crate::app::ProbeFamily::Egress);
    }

    #[test]
    fn broken_v6_through_a_tunnel_is_a_note_not_a_degradation() {
        use crate::app::FamilyProbe;
        // A tunnel that carries only v4 is how it is built, not a fault
        // the LAN can fix: the finding stands, but the footer and the
        // session bar stay green — as they do on a v4-only LAN.
        let mut s = healthy_state();
        s.netinfo.tunnel = Some("Cloudflare WARP".into());
        s.netinfo.tunnel_iface = "utun0".into();
        s.http.v4 = FamilyProbe::Ok(53.0);
        s.http.v6 = FamilyProbe::Fail("connect failed".into());
        let t = evaluate(&s);
        let f = t
            .findings
            .iter()
            .find(|f| f.cause == Cause::Ipv6Broken)
            .expect("still named");
        assert_eq!(f.severity, Severity::Info);
        assert!(f.summary.contains("tunnel"), "got: {}", f.summary);
        assert_eq!(
            session_state(&Verdict::Problems(t.findings.clone())),
            crate::session::SessionState::Healthy
        );

        // The same break behind a router is the router's or the ISP's
        // fault, and keeps its yellow.
        let mut s = healthy_state();
        s.http.v4 = FamilyProbe::Ok(53.0);
        s.http.v6 = FamilyProbe::Fail("connect failed".into());
        let t = evaluate(&s);
        let f = t
            .findings
            .iter()
            .find(|f| f.cause == Cause::Ipv6Broken)
            .unwrap();
        assert_eq!(f.severity, Severity::Degraded);
    }

    #[test]
    fn an_icmp_wall_with_a_working_web_check_is_degraded_but_usable() {
        let mut s = lossy_wall();
        s.http.v4 = crate::app::FamilyProbe::Ok(1578.0);
        assert!(!icmp_blackholed(&s), "partial loss is not a blackhole");
        let t = evaluate(&s);
        // The ping-derived outage claims are folded into one note-class
        // finding: the user is browsing over this "unreachable" link.
        assert!(
            t.findings.iter().all(|f| f.severity < Severity::Degraded),
            "outage-severity findings survived: {:?}",
            causes(&t)
        );
        let f = t
            .findings
            .iter()
            .find(|f| f.cause == Cause::UsableDegraded)
            .expect("degraded-but-usable note");
        assert_eq!(f.confidence, Confidence::Strong);
        assert!(
            f.evidence.iter().any(|e| e.contains("web check ok")),
            "evidence: {:?}",
            f.evidence
        );
        // Note-class means the baseline may fold: this is what lets a plane
        // network ever learn its own normal.
        assert_eq!(exit_code(&t, false), 0);
        // The ladder softens with it: yellow, not an outage-red ladder under
        // a "usable" headline.
        for area in [Area::Gateway, Area::Internet, Area::Destinations] {
            let rung = t.rungs.iter().find(|r| r.area == area).unwrap();
            assert_eq!(rung.status, RungStatus::Warn, "{area:?}: {}", rung.detail);
        }
    }

    #[test]
    fn latency_inflation_is_not_softened_by_a_working_web_check() {
        // 0% loss, latency 8× the idle floor: hotel-evening congestion. The
        // web answering does not refute congestion — the inflation claim is
        // the accurate one and must survive (found in the field: a Sheraton
        // read "heavy packet loss" while the actual story was bufferbloat).
        let mut s = healthy_state();
        let gw = s.targets.iter_mut().find(|t| t.discovered).unwrap();
        for _ in 0..20 {
            gw.record_reply(160.0);
        }
        gw.min_ever_ms = Some(19.0);
        s.http.v4 = crate::app::FamilyProbe::Ok(73.0);
        let t = evaluate(&s);
        assert!(!causes(&t).contains(&Cause::UsableDegraded));
        let f = t
            .findings
            .iter()
            .find(|f| f.cause == Cause::GatewayLan)
            .expect("inflation finding survives");
        assert!(f.summary.contains("inflated"), "got: {}", f.summary);
    }

    #[test]
    fn a_normally_clean_location_reports_loss_as_an_incident_not_weather() {
        // The same ICMP wall + working web, but at a location whose learned
        // normal is clean: this is an incident at home, not plane weather —
        // report it loudly and keep it out of the baseline.
        let mut s = icmp_wall();
        s.http.v4 = crate::app::FamilyProbe::Ok(300.0);
        s.baseline = Some(crate::baseline::Baseline {
            samples: crate::baseline::MIN_SAMPLES,
            anchor_loss_pct: Some(0.4),
            gateway_loss_pct: Some(0.1),
            ..Default::default()
        });
        let t = evaluate(&s);
        assert!(!causes(&t).contains(&Cause::UsableDegraded));
        assert!(t.findings.iter().any(|f| f.severity >= Severity::Degraded));
    }

    #[test]
    fn without_a_working_web_check_the_wall_stays_an_outage() {
        // http NotRun (default): nothing contradicts the ICMP story.
        let t = evaluate(&icmp_wall());
        assert!(causes(&t).contains(&Cause::GatewayLan));
        assert!(t.findings.iter().any(|f| f.severity == Severity::Down));
        assert!(!causes(&t).contains(&Cause::UsableDegraded));
    }

    #[test]
    fn a_blackhole_read_through_heavy_loss_is_not_a_finding() {
        let mut s = icmp_wall();
        s.pmtu = Some(crate::app::PmtuResult {
            target: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            iface_mtu: Some(1500),
            path_mtu: None,
            blackhole: true,
            pmtud_works: false,
        });
        let t = evaluate(&s);
        // The probe reads timeouts as "too big"; at 43% loss to its own
        // target a timeout means nothing about size.
        assert!(
            !causes(&t).contains(&Cause::PathMtu),
            "got: {:?}",
            causes(&t)
        );
        let check = t.checks.iter().find(|c| c.name == "path MTU").unwrap();
        assert_eq!(check.status, RungStatus::Unknown);
        assert!(check.detail.contains("not judged"), "got: {}", check.detail);

        // The same reading on a clean network is the real thing.
        let mut s = healthy_state();
        s.pmtu = Some(crate::app::PmtuResult {
            target: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            iface_mtu: Some(1500),
            path_mtu: Some(1200),
            blackhole: true,
            pmtud_works: false,
        });
        let t = evaluate(&s);
        assert!(causes(&t).contains(&Cause::PathMtu));
    }

    /// A target whose recent readings sit far above its established floor.
    fn inflated_probe(label: &str, addr: [u8; 4]) -> TargetStat {
        let mut t = probe(label, addr, 30, 0); // 30 × 10 ms: the floor
        for _ in 0..20 {
            t.record_reply(300.0);
        }
        t
    }

    #[test]
    fn the_floor_is_the_usual_best_not_one_lucky_reply() {
        let mut t = probe("x", [1, 1, 1, 1], 40, 0); // 40 × 10 ms
        t.record_reply(2.0);
        assert_eq!(t.min_ever_ms, Some(2.0));
        let f = t.floor_ms().unwrap();
        assert!(f >= 9.9, "p10 grades against the usual best, got {f}");
        // Too little history: the absolute minimum stands in.
        let t2 = probe("y", [2, 2, 2, 2], 5, 0);
        assert_eq!(t2.floor_ms(), t2.min_ever_ms);
    }

    #[test]
    fn uniform_inflation_blames_the_access_link_not_the_gateway() {
        // Gateway and every anchor inflated together, zero loss: hotel-evening
        // congestion. The only shared segment is the first hop.
        let mut s = AppState::new(vec![
            inflated_probe("Cloudflare", [1, 1, 1, 1]),
            inflated_probe("Google", [8, 8, 8, 8]),
            inflated_probe("Quad9", [9, 9, 9, 9]),
        ]);
        let mut gw = inflated_probe("gateway", [192, 168, 1, 1]);
        gw.discovered = true;
        s.targets.push(gw);
        s.netinfo.gateway_ip = "192.168.1.1".into();
        s.vitals.cores = vec![10.0; 8];

        let t = evaluate(&s);
        let f = t
            .findings
            .iter()
            .find(|f| f.cause == Cause::GatewayLan)
            .expect("congestion finding");
        assert!(
            f.summary.contains("access link congested"),
            "got: {}",
            f.summary
        );
        assert!(
            f.evidence.iter().any(|e| e.contains("anchors inflated")),
            "evidence: {:?}",
            f.evidence
        );
        // Nothing says the machine is loading the link: the congestion is
        // attributed outward, not left implicit.
        assert!(
            f.evidence
                .iter()
                .any(|e| e.contains("this machine is quiet")),
            "evidence: {:?}",
            f.evidence
        );
        // The internet rung agrees instead of printing a green check beside a
        // half-second p95.
        let rung = t.rungs.iter().find(|r| r.area == Area::Internet).unwrap();
        assert_eq!(rung.status, RungStatus::Warn);
        assert!(rung.detail.contains("latency inflated"), "{}", rung.detail);
    }

    #[test]
    fn own_upload_is_named_when_latency_inflates_under_it() {
        let mut s = AppState::new(vec![
            inflated_probe("Cloudflare", [1, 1, 1, 1]),
            inflated_probe("Google", [8, 8, 8, 8]),
        ]);
        let mut gw = inflated_probe("gateway", [192, 168, 1, 1]);
        gw.discovered = true;
        s.targets.push(gw);
        s.netinfo.gateway_ip = "192.168.1.1".into();
        s.vitals.cores = vec![10.0; 8];
        // A 10 Mb link with 4 Mb/s of our own upload on it.
        s.netinfo.link_speed_bps = Some(10_000_000);
        s.throughput.up_bps = 500_000.0;
        s.processes.push(crate::app::ProcBandwidth {
            name: "claude".into(),
            up_bps: 450_000.0,
            ..Default::default()
        });

        let t = evaluate(&s);
        let f = t
            .findings
            .iter()
            .find(|f| f.cause == Cause::GatewayLan)
            .expect("congestion finding");
        let load = f
            .evidence
            .iter()
            .find(|e| e.contains("this machine is loading the link"))
            .expect("load attribution");
        assert!(load.contains("claude"), "names the talker: {load}");
        assert!(load.contains("bufferbloat"), "{load}");
    }

    #[test]
    fn a_real_download_is_never_called_quiet() {
        // Two browser downloads totalling ~6.5 Mb/s on a hotel link whose true
        // capacity is unknown (no speed test learned, and the radio's nominal
        // 130 Mb/s is not it). Saturation can't be proven — but "this machine
        // is quiet" would be a lie. Found in the field: an Ubuntu ISO at
        // 800 KB/s read as "quiet" against the link-speed gate.
        let mut s = AppState::new(vec![
            inflated_probe("Cloudflare", [1, 1, 1, 1]),
            inflated_probe("Google", [8, 8, 8, 8]),
        ]);
        let mut gw = inflated_probe("gateway", [192, 168, 1, 1]);
        gw.discovered = true;
        s.targets.push(gw);
        s.netinfo.gateway_ip = "192.168.1.1".into();
        s.vitals.cores = vec![10.0; 8];
        s.throughput.down_bps = 800_000.0;
        s.processes.push(crate::app::ProcBandwidth {
            name: "firefox".into(),
            down_bps: 435_000.0,
            ..Default::default()
        });

        let t = evaluate(&s);
        let f = t
            .findings
            .iter()
            .find(|f| f.cause == Cause::GatewayLan)
            .expect("congestion finding");
        assert!(
            !f.evidence.iter().any(|e| e.contains("machine is quiet")),
            "evidence: {:?}",
            f.evidence
        );
        let hedged = f
            .evidence
            .iter()
            .find(|e| e.contains("may be part of the congestion"))
            .expect("hedged attribution");
        assert!(hedged.contains("firefox"), "names the talker: {hedged}");
    }

    #[test]
    fn a_recorded_speed_test_teaches_the_capacity_the_baseline_lacks() {
        // Same download as above, but the user has run [s] here: the recorded
        // 5.8 Mb/s is what this link has to give, so 6.4 Mb/s of own traffic
        // is saturation — claimable outright, not hedged.
        let mut s = AppState::new(vec![
            inflated_probe("Cloudflare", [1, 1, 1, 1]),
            inflated_probe("Google", [8, 8, 8, 8]),
        ]);
        let mut gw = inflated_probe("gateway", [192, 168, 1, 1]);
        gw.discovered = true;
        s.targets.push(gw);
        s.netinfo.gateway_ip = "192.168.1.1".into();
        s.vitals.cores = vec![10.0; 8];
        s.throughput.down_bps = 800_000.0;
        let (_, label) = crate::baseline::fingerprint(&s.netinfo).expect("fingerprintable");
        s.speed_history.push(crate::store::SpeedRecord {
            at: 1_700_000_000,
            provider: "Cloudflare".into(),
            down_mbps: 5.8,
            up_mbps: 5.2,
            idle_ms: None,
            loaded_ms: None,
            network: Some(label),
            medium: None,
            server: None,
        });

        let t = evaluate(&s);
        let f = t
            .findings
            .iter()
            .find(|f| f.cause == Cause::GatewayLan)
            .expect("congestion finding");
        assert!(
            f.evidence
                .iter()
                .any(|e| e.contains("loading the link") && e.contains("bufferbloat")),
            "evidence: {:?}",
            f.evidence
        );
    }

    #[test]
    fn a_recurring_evening_pattern_is_cited_from_the_history() {
        let mut s = healthy_state();
        let gw = s.targets.iter_mut().find(|t| t.discovered).unwrap();
        for _ in 0..10 {
            gw.record_reply(10.0);
        }
        for _ in 0..20 {
            gw.record_reply(300.0);
        }
        let (key, _) = crate::baseline::fingerprint(&s.netinfo).expect("fingerprintable");
        s.baseline_key = Some(key.clone());
        // Three past episodes, all starting at this hour on previous days —
        // built relative to now so the test holds at any time of day.
        let now = chrono::Utc::now().timestamp();
        for day in 0..3 {
            s.history.push(crate::history::Episode {
                network: key.clone(),
                at: now - day * 86_400,
                duration_secs: 600,
                cause: "gateway".into(),
                severity: "degraded".into(),
                summary: "gateway latency inflated".into(),
            });
        }

        let t = evaluate(&s);
        let f = t
            .findings
            .iter()
            .find(|f| f.cause == Cause::GatewayLan)
            .expect("inflation finding");
        assert!(
            f.evidence
                .iter()
                .any(|e| e.contains("the usual pattern here")),
            "evidence: {:?}",
            f.evidence
        );
    }

    #[test]
    fn load_blocks_the_fold_only_while_it_biases_the_numbers() {
        let mut s = healthy_state();
        if let Some(earlier) = Instant::now().checked_sub(Duration::from_secs(300)) {
            s.started = earlier;
        }
        let (key, label) = crate::baseline::fingerprint(&s.netinfo).expect("fingerprintable");
        s.baseline_key = Some(key);
        s.baseline = Some(crate::baseline::Baseline {
            label,
            ..Default::default()
        });
        s.verdict.current = Verdict::Healthy;
        // Saturating its own link, but latency is clean: honest numbers, and
        // a machine that always has *some* traffic must not starve the
        // baseline forever (the "learning from scratch for hours" bug).
        s.netinfo.link_speed_bps = Some(10_000_000);
        s.throughput.up_bps = 500_000.0;

        let mut healthy_run = 59;
        let mut taint = FoldTaint::default();
        let mut last_speed = Some(0);
        let io = baseline_step(&mut s, &mut healthy_run, &mut taint, &mut last_speed);
        assert!(
            matches!(io, BaselineIo::Save { .. }),
            "clean latency under load still folds"
        );

        // The same load with latency visibly inflated: the round trips are
        // the load's, not the network's — the minute still folds (loss and
        // signal are honest, and the location must be able to establish),
        // but latency-blind.
        let gw = s.targets.iter_mut().find(|t| t.discovered).unwrap();
        for _ in 0..20 {
            gw.record_reply(300.0);
        }
        healthy_run = 59;
        let before = s.baseline.as_ref().unwrap().samples;
        let clean_ms = s.baseline.as_ref().unwrap().gateway_ms;
        let io = baseline_step(&mut s, &mut healthy_run, &mut taint, &mut last_speed);
        assert!(matches!(io, BaselineIo::Save { .. }));
        let b = s.baseline.as_ref().unwrap();
        assert_eq!(b.samples, before + 1, "the location still establishes");
        // The first (clean) fold's 10 ms stands; the inflated 300 ms minute
        // moved it nowhere.
        assert_eq!(b.gateway_ms, clean_ms, "inflated round trips not learned");
        assert!(b.gateway_loss_pct.is_some(), "honest loss is learned");
    }

    #[test]
    fn a_congested_evening_folds_latency_blind_instead_of_never() {
        // The Sheraton bug, round three: with the congestion finding active
        // for hours, requiring a fully-healthy minute meant "learning from
        // scratch" forever. A latency-shaped finding folds latency-blind;
        // a loss-shaped one still blocks everything.
        let mut s = healthy_state();
        if let Some(earlier) = Instant::now().checked_sub(Duration::from_secs(300)) {
            s.started = earlier;
        }
        let (key, label) = crate::baseline::fingerprint(&s.netinfo).expect("fingerprintable");
        s.baseline_key = Some(key);
        s.baseline = Some(crate::baseline::Baseline {
            label,
            ..Default::default()
        });
        let mut congested = fake(Cause::GatewayLan);
        congested.summary =
            "access link congested — latency inflated on every path (205ms vs 51ms floor)".into();
        s.verdict.current = Verdict::Problems(vec![congested]);

        let mut healthy_run = 59;
        let mut taint = FoldTaint::default();
        let mut last_speed = Some(0);
        let io = baseline_step(&mut s, &mut healthy_run, &mut taint, &mut last_speed);
        assert!(matches!(io, BaselineIo::Save { .. }), "establishes anyway");
        let b = s.baseline.as_ref().unwrap();
        assert_eq!(b.samples, 1);
        assert_eq!(b.gateway_ms, None, "congested round trips not learned");

        // A loss-flavoured gateway finding is not latency-shaped: blocked.
        s.verdict.current = Verdict::Problems(vec![Finding {
            summary: "gateway losing packets (12% loss)".into(),
            ..fake(Cause::GatewayLan)
        }]);
        healthy_run = 59;
        let io = baseline_step(&mut s, &mut healthy_run, &mut taint, &mut last_speed);
        assert!(matches!(io, BaselineIo::None));
        assert_eq!(healthy_run, 0);
    }

    /// The VM bug: a permanently standing "IPv6 broken while IPv4 works"
    /// held the location at "learning from scratch" forever — though every
    /// number the fold records is a v4 measurement the finding cannot skew.
    #[test]
    fn findings_that_skew_nothing_folded_never_block_the_fold() {
        let mut s = healthy_state();
        if let Some(earlier) = Instant::now().checked_sub(Duration::from_secs(300)) {
            s.started = earlier;
        }
        let (key, label) = crate::baseline::fingerprint(&s.netinfo).expect("fingerprintable");
        s.baseline_key = Some(key);
        s.baseline = Some(crate::baseline::Baseline {
            label,
            ..Default::default()
        });
        s.verdict.current = Verdict::Problems(vec![fake(Cause::Ipv6Broken)]);

        let mut healthy_run = 59;
        let mut taint = FoldTaint::default();
        let mut last_speed = Some(0);
        let io = baseline_step(&mut s, &mut healthy_run, &mut taint, &mut last_speed);
        assert!(
            matches!(io, BaselineIo::Save { .. }),
            "v6-broken still folds"
        );
        let b = s.baseline.as_ref().unwrap();
        assert_eq!(b.samples, 1);
        assert!(b.gateway_ms.is_some(), "v4 numbers fold untouched");
        assert!(b.gateway_loss_pct.is_some());
    }

    /// A Degraded finding standing past WEATHER_SECS is the location's
    /// weather, not an episode: the minute folds in full, which is the only
    /// way a hotel-grade network can ever learn the loss normal it is meant
    /// to be graded against. The same finding while young still blocks.
    #[test]
    fn persistent_degradation_becomes_weather_and_folds() {
        let mut s = healthy_state();
        if let Some(earlier) = Instant::now().checked_sub(Duration::from_secs(3600)) {
            s.started = earlier;
        }
        let (key, label) = crate::baseline::fingerprint(&s.netinfo).expect("fingerprintable");
        s.baseline_key = Some(key);
        s.baseline = Some(crate::baseline::Baseline {
            label,
            ..Default::default()
        });
        let lossy = Finding {
            summary: "connection degraded but usable — heavy packet loss".into(),
            ..fake(Cause::UsableDegraded)
        };
        // Young: an incident. Nothing folds.
        s.verdict.current = Verdict::Problems(vec![Finding {
            since: Instant::now().checked_sub(Duration::from_secs(30)),
            ..lossy.clone()
        }]);
        let mut healthy_run = 59;
        let mut taint = FoldTaint::default();
        let mut last_speed = Some(0);
        let io = baseline_step(&mut s, &mut healthy_run, &mut taint, &mut last_speed);
        assert!(
            matches!(io, BaselineIo::None),
            "a young episode still blocks"
        );
        assert_eq!(healthy_run, 0);

        // The same finding standing 11 minutes: weather. Folds in full.
        s.verdict.current = Verdict::Problems(vec![Finding {
            since: Instant::now().checked_sub(Duration::from_secs(660)),
            ..lossy
        }]);
        healthy_run = 59;
        let io = baseline_step(&mut s, &mut healthy_run, &mut taint, &mut last_speed);
        assert!(matches!(io, BaselineIo::Save { .. }), "weather establishes");
        let b = s.baseline.as_ref().unwrap();
        assert_eq!(b.samples, 1);
        assert!(
            b.gateway_loss_pct.is_some(),
            "the weather itself is learned"
        );
    }

    /// The diner lesson: a finding that flaps — clearing, re-raising, never
    /// standing a full WEATHER_SECS — is still the location's weather once
    /// its episodes fill the window. Without that, a network that is
    /// degraded-but-usable all visit can never establish at all.
    #[test]
    fn flapping_degradation_becomes_weather_and_folds() {
        let mut s = healthy_state();
        if let Some(earlier) = Instant::now().checked_sub(Duration::from_secs(3600)) {
            s.started = earlier;
        }
        let (key, label) = crate::baseline::fingerprint(&s.netinfo).expect("fingerprintable");
        s.baseline_key = Some(key.clone());
        s.baseline = Some(crate::baseline::Baseline {
            label,
            ..Default::default()
        });
        let now = chrono::Utc::now().timestamp();
        let episode = |at: i64, secs: u64, net: &str| crate::history::Episode {
            network: net.to_string(),
            at,
            duration_secs: secs,
            cause: Cause::UsableDegraded.label().into(),
            severity: Severity::Degraded.label().into(),
            summary: "connection degraded but usable".into(),
        };
        // 300s + 200s of ended episodes plus the current 60s stretch: 560s
        // — just under WEATHER_SECS. An episode from a *different* network
        // that would put it over must not count.
        s.history.push(episode(now - 900, 300, &key));
        s.history.push(episode(now - 400, 200, &key));
        s.history
            .push(episode(now - 350, 500, "some-other-network"));
        s.verdict.current = Verdict::Problems(vec![Finding {
            summary: "connection degraded but usable — heavy packet loss".into(),
            since: Instant::now().checked_sub(Duration::from_secs(60)),
            ..fake(Cause::UsableDegraded)
        }]);
        let mut healthy_run = 59;
        let mut taint = FoldTaint::default();
        let mut last_speed = Some(0);
        let io = baseline_step(&mut s, &mut healthy_run, &mut taint, &mut last_speed);
        assert!(
            matches!(io, BaselineIo::None),
            "560s of flapping, mostly elsewhere, still blocks"
        );
        assert_eq!(healthy_run, 0);

        // One more episode on this network: the last 20 minutes have been
        // degraded more often than not — that is what this network *is*.
        s.history.push(episode(now - 100, 60, &key));
        healthy_run = 59;
        let io = baseline_step(&mut s, &mut healthy_run, &mut taint, &mut last_speed);
        assert!(
            matches!(io, BaselineIo::Save { .. }),
            "flapping weather establishes"
        );
        let b = s.baseline.as_ref().unwrap();
        assert_eq!(b.samples, 1);
        assert!(b.gateway_loss_pct.is_some(), "the weather is learned");
    }

    /// The filtered-hotspot case (the diner lesson, other half): port 443
    /// blocked while every other egress port answers is what that network
    /// *is* — the finding skews none of the folded numbers, so the location
    /// still establishes instead of starving at "learning".
    #[test]
    fn a_filtered_network_still_establishes() {
        let mut s = healthy_state();
        if let Some(earlier) = Instant::now().checked_sub(Duration::from_secs(300)) {
            s.started = earlier;
        }
        let (key, label) = crate::baseline::fingerprint(&s.netinfo).expect("fingerprintable");
        s.baseline_key = Some(key);
        s.baseline = Some(crate::baseline::Baseline {
            label,
            ..Default::default()
        });
        s.verdict.current = Verdict::Problems(vec![fake(Cause::WebFiltered)]);

        let mut healthy_run = 59;
        let mut taint = FoldTaint::default();
        let mut last_speed = Some(0);
        let io = baseline_step(&mut s, &mut healthy_run, &mut taint, &mut last_speed);
        assert!(matches!(io, BaselineIo::Save { .. }), "443-blocked folds");
        let b = s.baseline.as_ref().unwrap();
        assert_eq!(b.samples, 1);
        assert!(b.gateway_ms.is_some(), "v4 numbers fold untouched");
    }

    /// A resolver-shaped finding blanks only resolver time: slow DNS does
    /// not imply inflated round trips, so the minute still teaches latency
    /// and loss — just not dns_ms or web_ttfb_ms.
    #[test]
    fn slow_dns_folds_with_only_resolver_time_blanked() {
        let mut s = healthy_state();
        if let Some(earlier) = Instant::now().checked_sub(Duration::from_secs(300)) {
            s.started = earlier;
        }
        let (key, label) = crate::baseline::fingerprint(&s.netinfo).expect("fingerprintable");
        s.baseline_key = Some(key);
        s.baseline = Some(crate::baseline::Baseline {
            label,
            ..Default::default()
        });
        // Give the fixture resolver and web data for the taint to blank.
        let mut resolver = crate::app::DnsProbe::new("8.8.8.8".parse().unwrap());
        for _ in 0..3 {
            resolver.record(Some(80.0));
        }
        s.dns.push(resolver);
        for t in s.targets.iter_mut().filter(|t| !t.discovered) {
            t.web.hist.push(500.0);
        }
        s.verdict.current = Verdict::Problems(vec![fake(Cause::Dns)]);

        let mut healthy_run = 59;
        let mut taint = FoldTaint::default();
        let mut last_speed = Some(0);
        let io = baseline_step(&mut s, &mut healthy_run, &mut taint, &mut last_speed);
        assert!(
            matches!(io, BaselineIo::Save { .. }),
            "slow DNS still folds"
        );
        let b = s.baseline.as_ref().unwrap();
        assert_eq!(b.samples, 1);
        assert!(b.gateway_ms.is_some(), "honest latency is learned");
        assert!(b.dns_ms.is_none(), "slow resolver time is not learned");
        assert!(b.web_ttfb_ms.is_none(), "ttfb carries resolver time too");
    }

    #[test]
    fn congestion_wordings_stay_latency_shaped() {
        // latency_shaped reads the GatewayLan flavour off the summary; this
        // pins the real wordings to the match so a reword can't silently
        // turn congested evenings back into "learning from scratch".
        let mut s = healthy_state();
        let gw = s.targets.iter_mut().find(|t| t.discovered).unwrap();
        for _ in 0..10 {
            gw.record_reply(10.0);
        }
        for _ in 0..20 {
            gw.record_reply(300.0);
        }
        let t = evaluate(&s);
        let f = t
            .findings
            .iter()
            .find(|f| f.cause == Cause::GatewayLan)
            .expect("inflation finding");
        assert!(latency_shaped(f), "gateway flavour: {}", f.summary);

        let t = evaluate(&icmp_wall());
        let f = t
            .findings
            .iter()
            .find(|f| f.cause == Cause::GatewayLan)
            .expect("loss finding");
        assert!(!latency_shaped(f), "loss flavour: {}", f.summary);
    }

    #[test]
    fn loss_is_graded_against_the_location_normal_with_absolute_floors() {
        // No learned normal: the absolute scale stands.
        assert_eq!(loss_grade(0.0, None), RttGrade::Good);
        assert_eq!(loss_grade(3.0, None), RttGrade::Warn);
        assert_eq!(loss_grade(10.0, None), RttGrade::Bad);
        // A location whose weather is 30% loss: within 1.5× is its normal,
        // beyond 2× is genuinely worse than even that network's usual.
        assert_eq!(loss_grade(40.0, Some(30.0)), RttGrade::Good);
        assert_eq!(loss_grade(50.0, Some(30.0)), RttGrade::Warn);
        assert_eq!(loss_grade(70.0, Some(30.0)), RttGrade::Bad);
        // A clean location's ~0% normal must not shrink the floors.
        assert_eq!(loss_grade(0.5, Some(0.1)), RttGrade::Good);
    }

    #[test]
    fn learned_lossy_anchors_stop_reading_as_an_internet_outage() {
        // 8 of 20 recent lost = 40% loss on every anchor: an outage by
        // office standards, a normal Tuesday on this learned network.
        let mut s = AppState::new(vec![
            probe("Cloudflare", [1, 1, 1, 1], 12, 8),
            probe("Google", [8, 8, 8, 8], 12, 8),
            probe("Quad9", [9, 9, 9, 9], 12, 8),
        ]);
        let mut gw = probe("gateway", [192, 168, 1, 1], 20, 0);
        gw.discovered = true;
        s.targets.push(gw);
        s.netinfo.gateway_ip = "192.168.1.1".into();
        s.vitals.cores = vec![10.0; 8];

        // First visit, no baseline: this is an internet problem.
        let t = evaluate(&s);
        assert!(causes(&t).contains(&Cause::WideInternet));

        // Same numbers with the location's learned normal: no finding.
        s.baseline = Some(crate::baseline::Baseline {
            samples: crate::baseline::MIN_SAMPLES,
            anchor_loss_pct: Some(35.0),
            gateway_loss_pct: Some(0.0),
            ..Default::default()
        });
        let t = evaluate(&s);
        assert!(
            !causes(&t).contains(&Cause::WideInternet),
            "got: {:?}",
            causes(&t)
        );
    }
}
