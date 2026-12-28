//! Platform-specific probes that have no good cross-platform crate. Each public
//! function returns `None` where the platform is unsupported, so callers degrade
//! gracefully.

use crate::app::WifiInfo;

pub mod tools;
pub mod traceroute;

#[cfg(windows)]
mod etw;
#[cfg(windows)]
mod windows;

/// One counter source at a point in time, attributed to a process and, where
/// the platform says, to the remote endpoint it was talking to.
///
/// Every platform now counts per *socket* (or per pid+remote on Windows) rather
/// than per process. `key` identifies the counter so successive samples can be
/// diffed correctly — summing a process's live sockets is not monotonic,
/// because a closing socket takes its bytes out of the total.
pub struct ProcSample {
    /// Identity of the counter itself: a socket on macOS/Linux, a pid+remote
    /// pair on Windows.
    pub key: u64,
    pub pid: u32,
    pub name: String,
    pub bytes_in: u64,
    pub bytes_out: u64,
    /// Cumulative TCP retransmissions.
    pub retx: u64,
    /// The far end, when the socket has one. `None` for unconnected sockets
    /// (a UDP resolver socket, a listener) — their bytes still count for the
    /// process, just not for any address.
    pub remote: Option<(std::net::IpAddr, u16)>,
}

/// Parse a printed endpoint into address and port. Accepts the shapes the
/// tools print: `1.2.3.4:443`, `[2606:4700::1111]:443` (ss), `::1.8021` (nettop
/// separates a v6 port with a dot, since colons are taken), and a `%scope`
/// suffix on link-local addresses. `None` for the wildcard `*` forms.
// Used by the macOS (nettop) and Linux (ss) parsers; Windows reads ETW.
#[cfg_attr(windows, allow(dead_code))]
pub fn parse_endpoint(text: &str) -> Option<(std::net::IpAddr, u16)> {
    let text = text.trim();
    if text.is_empty() || text.starts_with('*') {
        return None;
    }
    let (addr, port) = if let Some(rest) = text.strip_prefix('[') {
        // [v6]:port
        let (a, p) = rest.split_once("]:")?;
        (a, p)
    } else if text.matches(':').count() > 1 {
        // Bare v6 — nettop's `addr.port`.
        text.rsplit_once('.')?
    } else {
        text.rsplit_once(':')?
    };
    let addr = addr.split('%').next().unwrap_or(addr);
    Some((addr.parse().ok()?, port.parse().ok()?))
}

/// Stable identity for a per-socket row that has no inode to key on: the pid,
/// the row's own text and its position among identical rows (a process can
/// hold several unbound `*:*` sockets that print the same).
// nettop rows have no inode to key on; ss and ETW do.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn socket_key(pid: u32, row: &str, nth: usize) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    pid.hash(&mut h);
    row.hash(&mut h);
    nth.hash(&mut h);
    h.finish()
}

/// Sample cumulative per-process network counters. `None` on platforms without
/// an unprivileged source, so per-process attribution degrades gracefully.
#[cfg(target_os = "macos")]
pub async fn proc_net_sample() -> Option<Vec<ProcSample>> {
    macos::proc_net_sample().await
}

#[cfg(target_os = "linux")]
pub async fn proc_net_sample() -> Option<Vec<ProcSample>> {
    linux::proc_net_sample().await
}

/// Windows has no *unprivileged* source, but it does have a privileged one:
/// an ETW session on `Microsoft-Windows-Kernel-Network`, which is what Task
/// Manager reads. `None` without the rights to open it.
#[cfg(windows)]
pub async fn proc_net_sample() -> Option<Vec<ProcSample>> {
    tokio::task::spawn_blocking(etw::sample).await.ok()?
}

/// Whether the platform has a per-process source that privilege would unlock.
///
/// Distinguishes "this OS cannot do it" from "this OS can, but not as you" —
/// the second is actionable and the first is not, and reporting the second as
/// the first would be a lie about the platform.
pub fn proc_needs_privilege() -> bool {
    cfg!(windows)
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
pub async fn proc_net_sample() -> Option<Vec<ProcSample>> {
    None
}

/// Live Wi-Fi signal metrics (fast, unprivileged; RSSI/noise/tx-rate don't
/// require location permission — only SSID/BSSID do).
pub struct WifiSignal {
    pub rssi_dbm: i32,
    /// `None` where the platform measures no noise floor, as Windows does not.
    /// Reporting 0 there would claim a 0 dBm floor rather than an absent one.
    pub noise_dbm: Option<i32>,
    pub tx_rate_mbps: f64,
    /// Receive rate. `None` where the platform exposes none: CoreWLAN
    /// publishes only `transmitRate`, and `/proc/net/wireless` carries no
    /// bitrate at all. Windows' association attributes report both.
    pub rx_rate_mbps: Option<f64>,
}

/// Sample the current Wi-Fi signal. `None` when not on Wi-Fi or unsupported.
#[cfg(target_os = "macos")]
pub fn wifi_signal() -> Option<WifiSignal> {
    macos::wifi_signal()
}

#[cfg(target_os = "linux")]
pub fn wifi_signal() -> Option<WifiSignal> {
    linux::wifi_signal()
}

#[cfg(windows)]
pub fn wifi_signal() -> Option<WifiSignal> {
    windows::wifi_signal()
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
pub fn wifi_signal() -> Option<WifiSignal> {
    None
}

/// The DNS search domains in force for the default interface: the suffixes
/// the OS appends to bare names ("nas" → "nas.thorpevillage.local"). They
/// name what only the network's own resolver can answer. Empty when the OS
/// has none configured or the source cannot be read.
#[cfg(not(windows))]
pub fn dns_search_domains(_iface_index: u32) -> Vec<String> {
    // resolv.conf is the one place every Unix agrees on: macOS's configd
    // writes it, systemd-resolved's stub carries `search`, and a hand-edited
    // one has it too. `search` and `domain` are alternatives for the same
    // thing; whichever appears, in order, deduplicated.
    std::fs::read_to_string("/etc/resolv.conf")
        .map(|text| parse_resolv_search(&text))
        .unwrap_or_default()
}

#[cfg(windows)]
pub fn dns_search_domains(iface_index: u32) -> Vec<String> {
    windows::dns_search_domains(iface_index)
}

/// The DHCP server that granted the current v4 lease on `iface`, when the OS
/// records one. `None` on static configs and where no lease source can be
/// read.
#[cfg(target_os = "macos")]
pub async fn dhcp_server(iface: &str, _iface_index: u32) -> Option<String> {
    // `ipconfig getoption` prints DHCP option 54 (the server identifier) from
    // the live lease — one line, no privileges needed. Anything that is not
    // an IPv4 address (errors land on stderr, but belt and braces) is "none".
    let out = tokio::process::Command::new("ipconfig")
        .args(["getoption", iface, "server_identifier"])
        .output()
        .await
        .ok()?;
    String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse::<std::net::Ipv4Addr>()
        .ok()
        .map(|a| a.to_string())
}

#[cfg(target_os = "linux")]
pub async fn dhcp_server(iface: &str, iface_index: u32) -> Option<String> {
    linux::dhcp_server(iface, iface_index).await
}

#[cfg(windows)]
pub async fn dhcp_server(_iface: &str, iface_index: u32) -> Option<String> {
    windows::dhcp_server(iface_index)
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
pub async fn dhcp_server(_iface: &str, _iface_index: u32) -> Option<String> {
    None
}

/// The kernel's routing table, as the platform's own tool prints it — raw and
/// unparaphrased, because "what does the routing table actually say" is the
/// question this answers (split-tunnel VPNs, 0.0.0.0/1 overrides, a missing
/// default). Blocking (shells out); call off the UI path. Empty lines trimmed
/// at both ends; an unrunnable tool reports itself in the output rather than
/// pretending the table is empty.
pub fn routing_table() -> Vec<String> {
    fn run(cmd: &str, args: &[&str]) -> Option<Vec<String>> {
        let out = std::process::Command::new(cmd).args(args).output().ok()?;
        if !out.status.success() {
            return None;
        }
        let text = String::from_utf8_lossy(&out.stdout);
        let lines: Vec<String> = text.lines().map(|l| l.trim_end().to_string()).collect();
        let start = lines.iter().position(|l| !l.is_empty())?;
        let end = lines.iter().rposition(|l| !l.is_empty())?;
        Some(lines[start..=end].to_vec())
    }

    #[cfg(target_os = "macos")]
    let table = run("netstat", &["-rn"]);
    #[cfg(target_os = "linux")]
    let table = {
        // `ip` is the native tool; netstat is the fallback on minimal images.
        let v4 = run("ip", &["-4", "route", "show"]);
        let v6 = run("ip", &["-6", "route", "show"]);
        match (v4, v6) {
            (None, None) => run("netstat", &["-rn"]),
            (v4, v6) => {
                let mut out = vec!["IPv4:".to_string()];
                out.extend(v4.unwrap_or_default());
                out.push(String::new());
                out.push("IPv6:".to_string());
                out.extend(v6.unwrap_or_default());
                Some(out)
            }
        }
    };
    #[cfg(windows)]
    let table = run("route", &["print"]);
    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    let table: Option<Vec<String>> = None;

    table.unwrap_or_else(|| {
        crate::errlog::log(
            "routes",
            "the platform's routing-table tool could not be run — [T] and the support bundle have no table",
        );
        vec!["could not read the routing table on this platform".to_string()]
    })
}

/// `search` / `domain` directives out of resolv.conf text.
#[cfg_attr(windows, allow(dead_code))]
pub fn parse_resolv_search(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        let mut words = line.split_whitespace();
        match words.next() {
            Some("search") | Some("domain") => {
                for d in words {
                    let d = d.trim_end_matches('.').to_string();
                    if !d.is_empty() && !out.iter().any(|o| o == &d) {
                        out.push(d);
                    }
                }
            }
            _ => {}
        }
    }
    out
}

/// Whether the console's current font contains every glyph in `chars` —
/// `None` when there is no console window or the font cannot be asked.
/// Windows-only: everywhere else the terminal emulator does its own font
/// fallback and the question has no single answer.
#[cfg(windows)]
pub fn console_font_has_glyphs(chars: &[char]) -> Option<bool> {
    windows::console_font_has_glyphs(chars)
}

/// Thermal / power state. A capped CPU can hold a speed test or an encrypted
/// tunnel below line rate, which is worth a note beside a poor throughput
/// figure; it does not lose or delay packets.
pub struct ThermalState {
    /// Short human summary, e.g. "nominal" or "CPU limited to 70%".
    pub summary: String,
    pub throttled: bool,
    /// "AC Power" / "Battery Power", where the platform reports it.
    pub power_source: String,
}

/// `None` on platforms with no unprivileged source. Linux exposes per-zone
/// temperatures under /sys, but no equivalent "am I being throttled" verdict,
/// so it is deliberately not guessed at.
#[cfg(target_os = "macos")]
pub async fn thermal_state() -> Option<ThermalState> {
    macos::thermal_state().await
}

#[cfg(windows)]
pub async fn thermal_state() -> Option<ThermalState> {
    windows::thermal_state().await
}

#[cfg(not(any(target_os = "macos", windows)))]
pub async fn thermal_state() -> Option<ThermalState> {
    None
}

/// Wi-Fi details for the active connection, when available.
#[cfg(target_os = "macos")]
pub async fn wifi_details() -> Option<WifiInfo> {
    macos::wifi_details().await
}

#[cfg(target_os = "linux")]
pub async fn wifi_details() -> Option<WifiInfo> {
    linux::wifi_details().await
}

#[cfg(windows)]
pub async fn wifi_details() -> Option<WifiInfo> {
    windows::wifi_details().await
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
pub async fn wifi_details() -> Option<WifiInfo> {
    None
}

#[cfg(target_os = "macos")]
mod macos {
    use super::{ProcSample, WifiSignal};
    use crate::app::WifiInfo;

    /// Read RSSI / noise / tx-rate via CoreWLAN. Returns `None` when there is no
    /// associated Wi-Fi interface. `rssiValue()` is 0 when not associated.
    pub fn wifi_signal() -> Option<WifiSignal> {
        use objc2_core_wlan::CWWiFiClient;
        // SAFETY: standard CoreWLAN read-only accessors on the shared client's
        // default interface; all return values are owned/primitive.
        unsafe {
            let client = CWWiFiClient::sharedWiFiClient();
            let iface = client.interface()?;
            let rssi = iface.rssiValue() as i32;
            let tx = iface.transmitRate();
            if rssi == 0 && tx == 0.0 {
                return None; // not associated
            }
            Some(WifiSignal {
                rssi_dbm: rssi,
                noise_dbm: Some(iface.noiseMeasurement() as i32),
                tx_rate_mbps: tx,
                // CoreWLAN has no receive-rate accessor, public or in the
                // `wdutil info` dump; the station's rx rate is not readable
                // on macOS without the private Apple80211 framework.
                rx_rate_mbps: None,
            })
        }
    }

    /// One-shot cumulative counters via `nettop`, one sample per socket. Note:
    /// passing `-s` makes nettop reject the arg set and print usage, so it is
    /// omitted; `-L 1` takes a single sample (~5s incl. startup); `-n` keeps
    /// remote addresses numeric. Unprivileged for the user's own processes.
    ///
    /// Without `-P` nettop lists each process followed by its sockets, and the
    /// process row is exactly the sum of the socket rows beneath it (checked
    /// against a live machine), so counting sockets loses nothing and gains the
    /// remote address — and a socket that closes takes only its own bytes.
    pub async fn proc_net_sample() -> Option<Vec<ProcSample>> {
        let out = tokio::process::Command::new("nettop")
            .args(["-n", "-L", "1", "-x", "-J", "bytes_in,bytes_out,re-tx"])
            .stdin(std::process::Stdio::null())
            .output()
            .await
            .ok()?;
        // Key off parseable content rather than exit status (nettop's status is
        // unreliable when stdout is not a TTY).
        let samples = parse_nettop(&String::from_utf8_lossy(&out.stdout));
        if samples.is_empty() {
            None
        } else {
            Some(samples)
        }
    }

    /// Parse nettop CSV. Requesting extra columns makes nettop prepend a `time`
    /// column and reorder fields, so map columns by header name rather than
    /// position. The first column has an empty header and holds either a
    /// process, `name.pid` (the pid follows the final dot; names contain dots),
    /// or one of its sockets, `tcp4 local<->remote` — indented in the TTY view
    /// but not in `-x` output, so it is told apart by its `tcp`/`udp` prefix.
    ///
    /// One sample per socket. A process listed with no sockets at all still
    /// gets its own row so its bytes are not lost.
    fn parse_nettop(text: &str) -> Vec<ProcSample> {
        let mut lines = text.lines().map(str::trim).filter(|l| !l.is_empty());
        let Some(header) = lines.next() else {
            return Vec::new();
        };
        let cols: Vec<&str> = header.split(',').collect();
        let idx = |name: &str| cols.iter().position(|c| *c == name);
        let (Some(i_in), Some(i_out)) = (idx("bytes_in"), idx("bytes_out")) else {
            return Vec::new();
        };
        let i_retx = idx("re-tx");
        // The process column is the empty-named one (skip a leading "time").
        let i_proc = cols.iter().position(|c| c.is_empty()).unwrap_or(0);

        fn get<'a>(row: &[&'a str], i: usize) -> &'a str {
            row.get(i).map(|s| s.trim()).unwrap_or("")
        }
        /// The process the following socket rows belong to.
        struct Proc {
            pid: u32,
            name: String,
            sockets: usize,
            /// Its own row's counters, used only if it lists no sockets.
            counters: (u64, u64, u64),
        }
        let mut samples = Vec::new();
        let mut current: Option<Proc> = None;
        // Identical socket rows under one process are told apart by position.
        let mut seen: std::collections::HashMap<u64, usize> = std::collections::HashMap::new();
        let flush = |cur: &Option<Proc>, samples: &mut Vec<ProcSample>| {
            if let Some(p) = cur
                && p.sockets == 0
            {
                samples.push(ProcSample {
                    key: p.pid as u64,
                    pid: p.pid,
                    name: p.name.clone(),
                    bytes_in: p.counters.0,
                    bytes_out: p.counters.1,
                    retx: p.counters.2,
                    remote: None,
                });
            }
        };
        for line in lines {
            let row: Vec<&str> = line.split(',').collect();
            let first = get(&row, i_proc);
            let counters = (
                get(&row, i_in).parse().unwrap_or(0),
                get(&row, i_out).parse().unwrap_or(0),
                i_retx
                    .map(|i| get(&row, i).parse().unwrap_or(0))
                    .unwrap_or(0),
            );
            let is_socket = ["tcp4 ", "tcp6 ", "udp4 ", "udp6 "]
                .iter()
                .any(|p| first.starts_with(p));
            if is_socket {
                let Some(p) = current.as_mut() else {
                    continue; // a socket before any process: not nettop's shape
                };
                p.sockets += 1;
                let remote = first
                    .split_once("<->")
                    .and_then(|(_, r)| super::parse_endpoint(r));
                let base = super::socket_key(p.pid, first, 0);
                let nth = seen.entry(base).or_default();
                let key = super::socket_key(p.pid, first, *nth);
                *nth += 1;
                samples.push(ProcSample {
                    key,
                    pid: p.pid,
                    name: p.name.clone(),
                    bytes_in: counters.0,
                    bytes_out: counters.1,
                    retx: counters.2,
                    remote,
                });
                continue;
            }
            let Some((name, pid_str)) = first.rsplit_once('.') else {
                continue;
            };
            let Ok(pid) = pid_str.parse::<u32>() else {
                continue;
            };
            flush(&current, &mut samples);
            current = Some(Proc {
                pid,
                name: name.to_string(),
                sockets: 0,
                counters,
            });
        }
        flush(&current, &mut samples);
        samples
    }

    /// Thermal and power state via `pmset`, which is unprivileged.
    pub async fn thermal_state() -> Option<super::ThermalState> {
        let therm = tokio::process::Command::new("pmset")
            .args(["-g", "therm"])
            .output()
            .await
            .ok()?;
        let (summary, throttled) = parse_therm(&String::from_utf8_lossy(&therm.stdout));

        // Power source is separate but cheap, and explains a throttle: a laptop
        // on battery may be limited deliberately rather than by heat.
        let power_source = tokio::process::Command::new("pmset")
            .args(["-g", "ps"])
            .output()
            .await
            .ok()
            .map(|o| parse_power_source(&String::from_utf8_lossy(&o.stdout)))
            .unwrap_or_default();

        Some(super::ThermalState {
            summary,
            throttled,
            power_source,
        })
    }

    /// `pmset -g therm` prints "No ... has been recorded" lines when all is
    /// well, and `CPU_Speed_Limit = N` when the CPU is being held back.
    fn parse_therm(text: &str) -> (String, bool) {
        let mut limit: Option<u32> = None;
        for line in text.lines() {
            if let Some((k, v)) = line.split_once('=')
                && k.trim().ends_with("CPU_Speed_Limit")
                && let Ok(n) = v.trim().parse::<u32>()
            {
                limit = Some(n);
            }
        }
        match limit {
            // 100 means "reported, and not limited".
            Some(n) if n < 100 => (format!("CPU limited to {n}%"), true),
            Some(_) => ("nominal".to_string(), false),
            None if text.contains("No thermal warning level") => ("nominal".to_string(), false),
            None => (String::new(), false),
        }
    }

    /// First line of `pmset -g ps` is "Now drawing from 'AC Power'".
    fn parse_power_source(text: &str) -> String {
        text.lines()
            .find_map(|l| l.split_once('\'').map(|(_, r)| r))
            .and_then(|r| r.split_once('\'').map(|(name, _)| name.to_string()))
            .unwrap_or_default()
    }

    /// Wi-Fi details for the active connection, from CoreWLAN.
    ///
    /// Nothing here asks the radio to scan. The current network's channel,
    /// width, PHY mode, signal and rate are read straight from the interface,
    /// and the neighbouring networks come from the scan cache macOS keeps for
    /// its own roaming and for the Wi-Fi menu. The previous source,
    /// `system_profiler SPAirPortDataType`, ran a fresh scan every time: the
    /// radio spent some 18 seconds a minute off-channel and the gateway's
    /// round-trip went from 4ms to a median of 20ms with spikes past 200ms —
    /// octomon measuring the jitter it was causing. Reading the cache costs
    /// a quarter of a second and no air time; the airspace figures are as
    /// old as the system's last scan, which is the same deal Windows gets.
    ///
    /// CoreWLAN withholds the SSID without Location permission (since macOS
    /// 14); `ipconfig getsummary` still names it, from the configuration
    /// side rather than the radio, so it fills that one gap.
    pub async fn wifi_details() -> Option<WifiInfo> {
        // CoreWLAN calls are synchronous and the cache read takes a moment.
        let (mut info, iface) = tokio::task::spawn_blocking(corewlan_details).await.ok()??;
        if info.ssid.is_empty() {
            info.ssid = ssid_from_ipconfig(&iface).await.unwrap_or_default();
        }
        Some(info)
    }

    /// Everything CoreWLAN gives: the details and the interface name.
    fn corewlan_details() -> Option<(WifiInfo, String)> {
        use objc2_core_wlan::CWWiFiClient;
        // SAFETY: read-only accessors on the shared client's default
        // interface; every return is owned or primitive.
        unsafe {
            let client = CWWiFiClient::sharedWiFiClient();
            let iface = client.interface()?;
            let rssi = iface.rssiValue() as i32;
            let tx = iface.transmitRate();
            if rssi == 0 && tx == 0.0 {
                return None; // not associated
            }
            let ours = iface.wlanChannel().map(|ch| {
                channel_spec(ch.channelNumber(), ch.channelBand().0, ch.channelWidth().0)
            });
            let scanned: Vec<(crate::app::Neighbour, i32)> = iface
                .cachedScanResults()
                .map(|set| {
                    set.iter()
                        .filter_map(|n| {
                            let ch = n.wlanChannel()?;
                            let spec = channel_spec(
                                ch.channelNumber(),
                                ch.channelBand().0,
                                ch.channelWidth().0,
                            );
                            Some((spec, n.rssiValue() as i32))
                        })
                        .collect()
                })
                .unwrap_or_default();
            let info = WifiInfo {
                ssid: iface.ssid().map(|s| s.to_string()).unwrap_or_default(),
                phy: phy_name(iface.activePHYMode().0).to_string(),
                channel: ours.as_ref().map(channel_string).unwrap_or_default(),
                rssi: format!("{rssi} dBm / {} dBm", iface.noiseMeasurement()),
                tx_rate: format!("{tx:.0} Mbps"),
                rx_rate: String::new(),
                neighbours: match ours {
                    Some(ours) => without_own(scanned, &ours, rssi),
                    None => scanned.into_iter().map(|(n, _)| n).collect(),
                },
            };
            let name = iface
                .interfaceName()
                .map(|s| s.to_string())
                .unwrap_or_else(|| "en0".to_string());
            Some((info, name))
        }
    }

    /// `kCWPHYMode*` raw values. 802.11be is not in the bindings yet but is
    /// the next value Apple assigned.
    fn phy_name(raw: isize) -> &'static str {
        match raw {
            1 => "802.11a",
            2 => "802.11b",
            3 => "802.11g",
            4 => "802.11n",
            5 => "802.11ac",
            6 => "802.11ax",
            7 => "802.11be",
            _ => "",
        }
    }

    /// A `CWChannel` as the rest of octomon describes one. Band and width
    /// come as `kCWChannelBand*` / `kCWChannelWidth*` raw values; unknown
    /// ones fall back the way `parse_channel` would — band from the channel
    /// number, width 20MHz.
    fn channel_spec(number: isize, band: isize, width: isize) -> crate::app::Neighbour {
        let channel = u16::try_from(number).unwrap_or(0);
        crate::app::Neighbour {
            channel,
            band_ghz: match band {
                1 => 2,
                2 => 5,
                3 => 6,
                _ if channel > 14 => 5,
                _ => 2,
            },
            width_mhz: match width {
                2 => 40,
                3 => 80,
                4 => 160,
                5 => 320,
                _ => 20,
            },
        }
    }

    /// "157 (5GHz, 80MHz)": the shape `parse_channel` reads back.
    fn channel_string(n: &crate::app::Neighbour) -> String {
        format!("{} ({}GHz, {}MHz)", n.channel, n.band_ghz, n.width_mhz)
    }

    /// The scan cache lists the network we are on as well. Without Location
    /// permission its BSSID is withheld, so our own entry is picked out as
    /// the one on our exact channel whose signal is nearest the live reading;
    /// one entry at most, so a genuine co-channel neighbour survives.
    fn without_own(
        scanned: Vec<(crate::app::Neighbour, i32)>,
        ours: &crate::app::Neighbour,
        our_rssi: i32,
    ) -> Vec<crate::app::Neighbour> {
        let own = scanned
            .iter()
            .enumerate()
            .filter(|(_, (n, _))| n == ours)
            .min_by_key(|(_, (_, rssi))| (rssi - our_rssi).abs())
            .map(|(i, _)| i);
        scanned
            .into_iter()
            .enumerate()
            .filter(|(i, _)| Some(*i) != own)
            .map(|(_, (n, _))| n)
            .collect()
    }

    /// The SSID from `ipconfig getsummary <iface>`, which reads it from the
    /// network configuration rather than the radio and so needs no Location
    /// permission. Unprivileged, immediate.
    async fn ssid_from_ipconfig(iface: &str) -> Option<String> {
        let out = tokio::process::Command::new("ipconfig")
            .args(["getsummary", iface])
            .output()
            .await
            .ok()?;
        if !out.status.success() {
            return None;
        }
        parse_ipconfig_ssid(&String::from_utf8_lossy(&out.stdout))
    }

    /// One "  SSID : <name>" line in the summary; a name may itself contain
    /// a colon, so only the first separator counts.
    fn parse_ipconfig_ssid(text: &str) -> Option<String> {
        text.lines().find_map(|l| {
            let (k, v) = l.split_once(':')?;
            (k.trim() == "SSID" && !v.trim().is_empty()).then(|| v.trim().to_string())
        })
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// CoreWLAN's channel description, in the string the rest of octomon
        /// parses: the round trip through `parse_channel` must be lossless.
        #[test]
        fn corewlan_channel_round_trips_through_parse_channel() {
            let ours = channel_spec(157, 2, 3);
            assert_eq!(channel_string(&ours), "157 (5GHz, 80MHz)");
            assert_eq!(
                crate::app::parse_channel(&channel_string(&ours)),
                Some(ours)
            );
            assert_eq!(channel_string(&channel_spec(6, 1, 1)), "6 (2GHz, 20MHz)");
            assert_eq!(channel_string(&channel_spec(37, 3, 4)), "37 (6GHz, 160MHz)");
        }

        /// Unknown band or width falls back the way a bare channel would:
        /// the band from the number, 20MHz.
        #[test]
        fn unknown_band_and_width_fall_back_like_a_bare_channel() {
            assert_eq!(channel_string(&channel_spec(36, 0, 0)), "36 (5GHz, 20MHz)");
            assert_eq!(channel_string(&channel_spec(11, 0, 0)), "11 (2GHz, 20MHz)");
        }

        #[test]
        fn phy_modes_are_named_as_system_profiler_named_them() {
            assert_eq!(phy_name(6), "802.11ax");
            assert_eq!(phy_name(5), "802.11ac");
            assert_eq!(phy_name(7), "802.11be");
            assert_eq!(phy_name(0), "");
        }

        /// The scan cache includes the network we are on. It is dropped once,
        /// by nearest signal, so a real co-channel neighbour still counts.
        #[test]
        fn own_network_is_dropped_from_the_cache_once() {
            let ours = channel_spec(157, 2, 3);
            let scanned = vec![
                (channel_spec(149, 2, 3), -70),
                (ours, -81), // a neighbour on our channel, weaker
                (ours, -58), // us
                (channel_spec(6, 1, 1), -40),
            ];
            let left = without_own(scanned, &ours, -58);
            assert_eq!(left.len(), 3);
            assert_eq!(left.iter().filter(|n| **n == ours).count(), 1);

            // Not in the cache at all: nothing is dropped.
            let scanned = vec![(channel_spec(149, 2, 3), -70)];
            assert_eq!(without_own(scanned, &ours, -58).len(), 1);
        }

        #[test]
        fn ipconfig_summary_names_the_ssid() {
            let text = "<dictionary> {\n  BSSID : 0:11:22:33:44:55\n  IPv4 : <array> {\n  SSID : Caf\u{e9}: upstairs\n  Security : WPA2_PSK\n}\n";
            assert_eq!(
                parse_ipconfig_ssid(text).as_deref(),
                Some("Caf\u{e9}: upstairs")
            );
            assert_eq!(parse_ipconfig_ssid("  SSID : \n"), None);
            assert_eq!(parse_ipconfig_ssid("no wifi here"), None);
        }

        /// Against the live radio. `cargo test -- --ignored --nocapture live_wifi`
        #[tokio::test]
        #[ignore = "requires an associated Wi-Fi interface"]
        async fn live_wifi_details() {
            let t = std::time::Instant::now();
            let w = wifi_details().await.expect("associated");
            println!(
                "{:?}: ssid={:?} phy={} ch={} rssi={} tx={} neighbours={}",
                t.elapsed(),
                w.ssid,
                w.phy,
                w.channel,
                w.rssi,
                w.tx_rate,
                w.neighbours.len()
            );
            assert!(w.channel_spec().is_some());
        }

        /// Verbatim shape of `nettop -n -L 1 -x -J bytes_in,bytes_out,re-tx`:
        /// a process row, then its sockets. Every socket becomes a sample; the
        /// process row does not, since it is the sum of them.
        #[test]
        fn nettop_gives_one_sample_per_socket_with_its_remote() {
            let text = ",bytes_in,bytes_out,re-tx,
kernel_task.0,388658915,173246711,0,
tcp4 192.168.1.89:65068<->192.168.1.20:445,388658915,173246711,0,
launchd.1,0,0,0,
tcp4 127.0.0.1:8021<->*:*,,,,
tcp6 ::1.8021<->*.*,,,,
syslogd.572,0,107228,0,
udp4 *:60669<->*:*,0,107228,0,
apsd.578,355146,673496,12,
tcp4 192.168.1.89:60926<->17.57.144.120:5223,355146,673496,12,
Safari.900,10,20,0,
tcp6 2001:db8::5.52000<->2606:4700::6810:84e5.443,10,20,0,
";
            let s = parse_nettop(text);
            let by_pid = |pid: u32| s.iter().filter(|p| p.pid == pid).collect::<Vec<_>>();

            let k = by_pid(0);
            assert_eq!(k.len(), 1);
            assert_eq!(k[0].name, "kernel_task");
            assert_eq!((k[0].bytes_in, k[0].bytes_out), (388658915, 173246711));
            assert_eq!(k[0].remote, Some(("192.168.1.20".parse().unwrap(), 445)));

            // Listeners have no remote and no bytes, but are still sockets.
            let l = by_pid(1);
            assert_eq!(l.len(), 2);
            assert!(l.iter().all(|p| p.remote.is_none() && p.bytes_in == 0));
            assert_ne!(l[0].key, l[1].key, "distinct sockets, distinct keys");

            // An unbound UDP socket keeps its bytes for the process.
            let u = by_pid(572);
            assert_eq!(u.len(), 1);
            assert_eq!(u[0].bytes_out, 107228);
            assert_eq!(u[0].remote, None);

            let a = by_pid(578);
            assert_eq!(a[0].retx, 12);
            assert_eq!(a[0].remote, Some(("17.57.144.120".parse().unwrap(), 5223)));

            // nettop separates a v6 port with a dot.
            let v6 = by_pid(900);
            assert_eq!(
                v6[0].remote,
                Some(("2606:4700::6810:84e5".parse().unwrap(), 443))
            );

            assert!(
                !s.iter().any(|p| p.name == "kernel_task" && p.key == 0),
                "the process row itself is not a sample when it has sockets"
            );
        }

        /// Against the real nettop. Ignored by default — needs the tool and
        /// live sockets. `cargo test -- --ignored --nocapture live_nettop`
        #[tokio::test]
        #[ignore = "requires nettop and live sockets"]
        async fn live_nettop() {
            let s = proc_net_sample().await.expect("nettop runs");
            let with_remote = s.iter().filter(|p| p.remote.is_some()).count();
            println!("{} sockets, {with_remote} with a remote", s.len());
            for p in s.iter().filter(|p| p.remote.is_some()).take(8) {
                println!(
                    "  {:>6} {:<18} {:?} in={} out={}",
                    p.pid, p.name, p.remote, p.bytes_in, p.bytes_out
                );
            }
            assert!(
                with_remote > 0,
                "a live machine has at least one connection"
            );
        }

        /// A process listed with no socket rows keeps a row of its own.
        #[test]
        fn nettop_process_without_sockets_is_still_counted() {
            let text = ",bytes_in,bytes_out,
odd.42,10,20,
";
            let s = parse_nettop(text);
            assert_eq!(s.len(), 1);
            assert_eq!((s[0].pid, s[0].bytes_in, s[0].remote), (42, 10, None));
        }

        /// Keys are stable across samples: the same socket text under the same
        /// pid hashes the same, so successive samples diff correctly.
        #[test]
        fn nettop_socket_keys_are_stable_and_positional() {
            let text = ",bytes_in,bytes_out,
p.1,0,0,
udp4 *:*<->*:*,1,0,
udp4 *:*<->*:*,2,0,
";
            let a = parse_nettop(text);
            let b = parse_nettop(text);
            assert_eq!(a.len(), 2);
            assert_eq!(a[0].key, b[0].key);
            assert_eq!(a[1].key, b[1].key);
            assert_ne!(a[0].key, a[1].key);
        }
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::{ProcSample, WifiSignal};
    use crate::app::{Neighbour, WifiInfo};

    /// Live signal from `/proc/net/wireless`, which the kernel exposes to any
    /// user — no `iw`, no netlink, no privilege. Column 3 is the signal level in
    /// dBm and column 4 the noise floor.
    pub fn wifi_signal() -> Option<WifiSignal> {
        let text = std::fs::read_to_string("/proc/net/wireless").ok()?;
        parse_proc_wireless(&text)
    }

    fn parse_proc_wireless(text: &str) -> Option<WifiSignal> {
        // Two header lines, then one row per interface.
        for line in text.lines().skip(2) {
            let Some((_iface, rest)) = line.split_once(':') else {
                continue;
            };
            let f: Vec<&str> = rest.split_whitespace().collect();
            if f.len() < 4 {
                continue;
            }
            // Values carry a trailing '.' ("-40.") and are floats in the spec.
            let num = |s: &str| s.trim_end_matches('.').parse::<f64>().ok();
            let (Some(level), Some(noise)) = (num(f[2]), num(f[3])) else {
                continue;
            };
            if level == 0.0 {
                continue; // not associated
            }
            return Some(WifiSignal {
                rssi_dbm: level as i32,
                noise_dbm: Some(noise as i32),
                // /proc/net/wireless has no bitrate in either direction; the
                // details probe reads both from `iw` when it is installed.
                tx_rate_mbps: 0.0,
                rx_rate_mbps: None,
            });
        }
        None
    }

    /// The DHCP server of the current v4 lease, from whichever lease store
    /// this distribution keeps: systemd-networkd's per-index lease file
    /// (readable by anyone), else NetworkManager via `nmcli`.
    pub async fn dhcp_server(iface: &str, iface_index: u32) -> Option<String> {
        if let Ok(text) =
            tokio::fs::read_to_string(format!("/run/systemd/netif/leases/{iface_index}")).await
        {
            for line in text.lines() {
                if let Some(v) = line.strip_prefix("SERVER_ADDRESS=") {
                    let v = v.trim();
                    if !v.is_empty() {
                        return Some(v.to_string());
                    }
                }
            }
        }
        let out = tokio::process::Command::new("nmcli")
            .args(["-g", "DHCP4.OPTION", "device", "show", iface])
            .output()
            .await
            .ok()?;
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            // Lines look like "dhcp_server_identifier = 192.168.1.1".
            if let Some((k, v)) = line.split_once('=')
                && k.trim().ends_with("dhcp_server_identifier")
            {
                return Some(v.trim().to_string());
            }
        }
        None
    }

    /// Wi-Fi details, preferring `nmcli` over `iw`.
    ///
    /// `iw` is the obvious choice but is absent from a default Ubuntu install
    /// (only *suggested* by netplan-generator, which apt never pulls in) and
    /// from Fedora's Core group. NetworkManager ships in Fedora's Core and on
    /// every mainstream desktop, so `nmcli` reaches more machines — and it reads
    /// the scan cache unprivileged, where `iw scan` needs CAP_NET_ADMIN.
    pub async fn wifi_details() -> Option<WifiInfo> {
        let mut info = match nmcli_active().await {
            Some(mut info) => {
                // nmcli's RATE column is the network's advertised maximum, not
                // the rate this station is using, and it has no receive side.
                // `iw dev <if> link` reports both live bitrates when present.
                if let Some(link) = iw_link().await {
                    if !link.tx_rate.is_empty() {
                        info.tx_rate = link.tx_rate;
                    }
                    info.rx_rate = link.rx_rate;
                }
                info
            }
            None => iw_link().await?,
        };
        info.neighbours = scan_neighbours().await;
        Some(info)
    }

    /// The connected link as `iw dev <if> link` describes it. `None` without
    /// `iw`, without a wireless interface, or when the radio is unassociated.
    async fn iw_link() -> Option<WifiInfo> {
        let iface = wireless_iface()?;
        let out = tokio::process::Command::new("iw")
            .args(["dev", &iface, "link"])
            .output()
            .await
            .ok()?;
        if !out.status.success() {
            return None;
        }
        parse_iw_link(&String::from_utf8_lossy(&out.stdout))
    }

    /// The connected network, from NetworkManager's view.
    async fn nmcli_active() -> Option<WifiInfo> {
        let out = tokio::process::Command::new("nmcli")
            .args([
                "-t",
                "-f",
                "ACTIVE,SSID,CHAN,FREQ,SIGNAL,RATE",
                "device",
                "wifi",
                "list",
            ])
            .output()
            .await
            .ok()?;
        if !out.status.success() {
            return None;
        }
        parse_nmcli_active(&String::from_utf8_lossy(&out.stdout))
    }

    /// `nmcli -t` rows are colon-separated:
    /// "yes:my-network:36:5180 MHz:74:270 Mbit/s". Only the active row matters.
    fn parse_nmcli_active(text: &str) -> Option<WifiInfo> {
        for line in text.lines() {
            let f: Vec<&str> = line.split(':').collect();
            if f.len() < 4 || f[0].trim() != "yes" {
                continue;
            }
            let channel: u16 = f[2].trim().parse().ok()?;
            let mhz: u32 = f[3].split_whitespace().next()?.parse().ok()?;
            let (_, band) = channel_from_freq(mhz)?;
            let mut info = WifiInfo {
                ssid: f[1].trim().to_string(),
                // nmcli exposes no channel width; 20MHz under-counts overlap
                // rather than inventing it.
                channel: format!("{channel} ({band}GHz, 20MHz)"),
                ..Default::default()
            };
            if let Some(rate) = f.get(5) {
                info.tx_rate = rate.trim().to_string();
            }
            return Some(info);
        }
        None
    }

    /// First interface listed in `/proc/net/wireless`.
    fn wireless_iface() -> Option<String> {
        let text = std::fs::read_to_string("/proc/net/wireless").ok()?;
        text.lines()
            .skip(2)
            .find_map(|l| l.split_once(':').map(|(n, _)| n.trim().to_string()))
    }

    /// Parse `iw dev <if> link`. Returns `None` when the radio is unassociated,
    /// where `iw` prints "Not connected.".
    fn parse_iw_link(text: &str) -> Option<WifiInfo> {
        if text.contains("Not connected") {
            return None;
        }
        let mut info = WifiInfo::default();
        let mut freq_mhz: Option<u32> = None;
        for line in text.lines() {
            let line = line.trim();
            if let Some(v) = line.strip_prefix("SSID: ") {
                info.ssid = v.trim().to_string();
            } else if let Some(v) = line.strip_prefix("freq: ") {
                freq_mhz = v.split_whitespace().next()?.parse().ok();
            } else if let Some(v) = line.strip_prefix("signal: ") {
                info.rssi = v.trim().to_string();
            } else if let Some(v) = line.strip_prefix("rx bitrate: ") {
                info.rx_rate = v.trim().to_string();
            } else if let Some(v) = line.strip_prefix("tx bitrate: ") {
                info.tx_rate = v.trim().to_string();
                // "540.0 MBit/s VHT-MCS 7 80MHz ..." also carries the width.
                if let Some(w) = v.split_whitespace().find(|t| t.ends_with("MHz")) {
                    info.phy = w.to_string();
                }
            }
        }
        // iw reports frequency, not channel; the rest of octomon speaks the
        // "<channel> (<band>GHz, <width>MHz)" shape macOS uses.
        if let Some(mhz) = freq_mhz {
            let width = info
                .phy
                .strip_suffix("MHz")
                .and_then(|w| w.parse::<u16>().ok())
                .unwrap_or(20);
            if let Some((channel, band)) = channel_from_freq(mhz) {
                info.channel = format!("{channel} ({band}GHz, {width}MHz)");
            }
        }
        info.phy = String::new(); // width was borrowed above; PHY mode is not in `iw link`
        Some(info)
    }

    /// Map a centre frequency back to (channel, band in GHz).
    fn channel_from_freq(mhz: u32) -> Option<(u16, u16)> {
        match mhz {
            2412..=2484 => Some((((mhz - 2407) / 5) as u16, 2)),
            5000..=5895 => Some((((mhz - 5000) / 5) as u16, 5)),
            5955..=7115 => Some((((mhz - 5950) / 5) as u16, 6)),
            _ => None,
        }
    }

    /// Neighbouring networks from NetworkManager's cached scan results.
    async fn scan_neighbours() -> Vec<Neighbour> {
        let Ok(out) = tokio::process::Command::new("nmcli")
            .args(["-t", "-f", "CHAN,FREQ", "device", "wifi", "list"])
            .output()
            .await
        else {
            return Vec::new();
        };
        if !out.status.success() {
            return Vec::new();
        }
        parse_nmcli(&String::from_utf8_lossy(&out.stdout))
    }

    /// `nmcli -t` is colon-separated: "36:5180 MHz".
    fn parse_nmcli(text: &str) -> Vec<Neighbour> {
        text.lines()
            .filter_map(|line| {
                let mut f = line.split(':');
                let channel: u16 = f.next()?.trim().parse().ok()?;
                let mhz: u32 = f.next()?.split_whitespace().next()?.parse().ok()?;
                let (_, band_ghz) = channel_from_freq(mhz)?;
                // nmcli does not report channel width; 20MHz is the conservative
                // assumption — it under-counts overlap rather than inventing it.
                Some(Neighbour {
                    channel,
                    band_ghz,
                    width_mhz: 20,
                })
            })
            .collect()
    }

    /// Per-process network usage from `ss -tinp`: socket byte counters attributed
    /// to the owning process. Linux has no unprivileged per-process byte counter
    /// (`/proc/<pid>/net/dev` is namespace-wide, and nethogs/eBPF need root), so
    /// this sums TCP sockets instead. It therefore covers TCP only, and only the
    /// current user's processes.
    pub async fn proc_net_sample() -> Option<Vec<ProcSample>> {
        let out = tokio::process::Command::new("ss")
            .args(["-tinpeH"])
            .stdin(std::process::Stdio::null())
            .output()
            .await
            // Only a failure to run means "unsupported" — `ss` not installed.
            .ok()?;
        // An empty result is a normal moment with no open TCP sockets, not a
        // reason to disable per-process bandwidth for the rest of the session.
        Some(parse_ss(&String::from_utf8_lossy(&out.stdout)))
    }

    /// Parse `ss -tinpeH`. Each socket spans two lines: the address line carries
    /// `users:(("name",pid=123,fd=4))` and `ino:NNN`, and the following line the
    /// tcp_info fields including `bytes_sent:`, `bytes_received:` and
    /// `retrans:a/b`.
    ///
    /// One sample per *socket*, keyed by inode. Aggregating to the process here
    /// would be wrong: `ss` lists only open sockets, so a process total falls
    /// when a connection closes, and the drop cancels out real traffic.
    fn parse_ss(text: &str) -> Vec<ProcSample> {
        /// (pid, process name, inode, remote endpoint) of the socket line
        /// whose `skmem`/counters line is expected next.
        type Pending = (u32, String, u64, Option<(std::net::IpAddr, u16)>);
        let mut out: Vec<ProcSample> = Vec::new();
        let mut current: Option<Pending> = None;

        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            // An indented continuation line holds this socket's counters.
            let is_continuation = line.starts_with([' ', '\t']) && current.is_some();
            if is_continuation {
                let (pid, name, key, remote) = current.take().unwrap();
                let mut sample = ProcSample {
                    key,
                    pid,
                    name,
                    bytes_in: 0,
                    bytes_out: 0,
                    retx: 0,
                    remote,
                };
                for tok in trimmed.split_whitespace() {
                    if let Some(v) = tok.strip_prefix("bytes_sent:") {
                        sample.bytes_out = v.parse().unwrap_or(0);
                    } else if let Some(v) = tok.strip_prefix("bytes_received:") {
                        sample.bytes_in = v.parse().unwrap_or(0);
                    } else if let Some(v) = tok.strip_prefix("retrans:") {
                        // "retrans:0/12" — cumulative total is after the slash.
                        let total = v.split('/').nth(1).unwrap_or("0");
                        sample.retx = total.parse().unwrap_or(0);
                    }
                }
                out.push(sample);
                continue;
            }
            current = parse_ss_users(trimmed)
                .map(|(pid, name, ino)| (pid, name, ino, parse_ss_peer(trimmed)));
        }
        out
    }

    /// The peer endpoint from an address line: with `-t` the columns run
    /// `State Recv-Q Send-Q Local Peer …`, so the peer is the fifth token.
    /// v6 comes bracketed, `[2606:4700::1111]:443`, which `parse_endpoint`
    /// understands.
    fn parse_ss_peer(line: &str) -> Option<(std::net::IpAddr, u16)> {
        super::parse_endpoint(line.split_whitespace().nth(4)?)
    }

    /// Pull (pid, name, socket inode) out of an address line such as
    /// `... users:(("firefox",pid=1234,fd=56)) ino:4426481 sk:1001`.
    fn parse_ss_users(line: &str) -> Option<(u32, String, u64)> {
        let rest = line.split("users:((").nth(1)?;
        let name = rest.split('"').nth(1)?.to_string();
        let digits = |s: &str| -> Option<u64> {
            s.chars()
                .take_while(|c| c.is_ascii_digit())
                .collect::<String>()
                .parse()
                .ok()
        };
        let pid = digits(rest.split("pid=").nth(1)?)? as u32;
        // Without `-e` there is no inode; fall back to the pid so the sample is
        // still usable, just coarser.
        let ino = line
            .split("ino:")
            .nth(1)
            .and_then(digits)
            .unwrap_or(pid as u64);
        Some((pid, name, ino))
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn proc_wireless_gives_signal_and_noise() {
            let text = "Inter-| sta-|   Quality        |   Discarded packets\n\
                        face | tus | link level noise |  nwid  crypt   frag\n\
                        wlp3s0: 0000   70.  -40.  -95.       0      0      0\n";
            let s = parse_proc_wireless(text).expect("associated");
            assert_eq!(s.rssi_dbm, -40);
            assert_eq!(s.noise_dbm, Some(-95));
        }

        #[test]
        fn unassociated_radio_reports_nothing() {
            let text = "h1\nh2\nwlp3s0: 0000    0.    0.    0.       0      0      0\n";
            assert!(parse_proc_wireless(text).is_none());
        }

        #[test]
        fn iw_link_becomes_a_macos_shaped_channel() {
            let text = "Connected to 11:22:33:44:55:66 (on wlp3s0)\n\
                        \tSSID: my-network\n\
                        \tfreq: 5180\n\
                        \tsignal: -42 dBm\n\
                        \trx bitrate: 866.7 MBit/s VHT-MCS 9 80MHz short GI VHT-NSS 2\n\
                        \ttx bitrate: 540.0 MBit/s VHT-MCS 7 80MHz short GI\n";
            let info = parse_iw_link(text).expect("connected");
            assert_eq!(info.ssid, "my-network");
            assert_eq!(info.rssi, "-42 dBm");
            // Both directions, each as iw words it; the asymmetry is the point.
            assert_eq!(info.tx_rate, "540.0 MBit/s VHT-MCS 7 80MHz short GI");
            assert_eq!(
                info.rx_rate,
                "866.7 MBit/s VHT-MCS 9 80MHz short GI VHT-NSS 2"
            );
            // 5180MHz is channel 36, and the width comes off the bitrate line.
            assert_eq!(info.channel, "36 (5GHz, 80MHz)");
            assert_eq!(info.channel_spec().unwrap().channel, 36);
        }

        #[test]
        fn unconnected_iw_link_is_none() {
            assert!(parse_iw_link("Not connected.\n").is_none());
        }

        #[test]
        fn frequencies_map_to_the_right_band() {
            assert_eq!(channel_from_freq(2412), Some((1, 2)));
            assert_eq!(channel_from_freq(2437), Some((6, 2)));
            assert_eq!(channel_from_freq(5180), Some((36, 5)));
            assert_eq!(channel_from_freq(5805), Some((161, 5)));
            assert_eq!(channel_from_freq(6135), Some((37, 6)));
            assert_eq!(channel_from_freq(1234), None);
        }

        #[test]
        fn nmcli_active_row_gives_ssid_and_channel() {
            let text = "no:neighbour-net:1:2412 MHz:47:130 Mbit/s\n\
                        yes:my-network:36:5180 MHz:74:270 Mbit/s\n\
                        no:other:161:5805 MHz:30:54 Mbit/s\n";
            let info = parse_nmcli_active(text).expect("an active row");
            assert_eq!(info.ssid, "my-network");
            assert_eq!(info.channel, "36 (5GHz, 20MHz)");
            assert_eq!(info.tx_rate, "270 Mbit/s");
            assert_eq!(info.channel_spec().unwrap().band_ghz, 5);
        }

        #[test]
        fn nmcli_with_no_active_network_falls_through() {
            assert!(parse_nmcli_active("no:a:1:2412 MHz:47:130 Mbit/s\n").is_none());
            assert!(parse_nmcli_active("").is_none());
        }

        #[test]
        fn nmcli_scan_becomes_neighbours() {
            let out = "1:2412 MHz\n36:5180 MHz\n161:5805 MHz\nbogus\n";
            let n = parse_nmcli(out);
            assert_eq!(n.len(), 3);
            assert_eq!((n[0].channel, n[0].band_ghz), (1, 2));
            assert_eq!((n[2].channel, n[2].band_ghz), (161, 5));
        }

        /// One sample per *socket*, not per process: `ss` lists only open
        /// sockets, so a process total falls when a connection closes, and the
        /// drop would cancel out real traffic. The collector sums the deltas.
        #[test]
        fn ss_output_is_one_sample_per_socket() {
            let text = "\
ESTAB 0 0 10.0.0.2:443 1.1.1.1:443 users:((\"firefox\",pid=100,fd=64)) ino:111 sk:1
\t cubic wscale:7,7 rtt:12.5/1.0 bytes_sent:1000 bytes_received:5000 retrans:0/3
ESTAB 0 0 10.0.0.2:80 2.2.2.2:80 users:((\"firefox\",pid=100,fd=65)) ino:222 sk:2
\t cubic rtt:9/1 bytes_sent:500 bytes_received:2500 retrans:0/1
ESTAB 0 0 10.0.0.2:22 3.3.3.3:22 users:((\"ssh\",pid=200,fd=3)) ino:333 sk:3
\t cubic rtt:30/2 bytes_sent:99 bytes_received:77
";
            let mut s = parse_ss(text);
            s.sort_by_key(|p| p.key);
            assert_eq!(s.len(), 3, "three sockets, three counters");

            // Firefox's two sockets stay separate, each with its own identity.
            assert_eq!(
                (s[0].key, s[0].pid, s[0].name.as_str()),
                (111, 100, "firefox")
            );
            assert_eq!((s[0].bytes_out, s[0].bytes_in, s[0].retx), (1000, 5000, 3));
            assert_eq!((s[1].key, s[1].pid), (222, 100));
            assert_eq!((s[1].bytes_out, s[1].bytes_in, s[1].retx), (500, 2500, 1));

            assert_eq!((s[2].key, s[2].pid, s[2].name.as_str()), (333, 200, "ssh"));
            assert_eq!(
                s[2].retx, 0,
                "ss omits retrans: entirely when there are none"
            );
            // Each socket knows who it was talking to.
            assert_eq!(s[0].remote, Some(("1.1.1.1".parse().unwrap(), 443)));
            assert_eq!(s[2].remote, Some(("3.3.3.3".parse().unwrap(), 22)));
        }

        #[test]
        fn ss_peers_come_in_v4_and_bracketed_v6() {
            let text = "ESTAB 0 0 [2001:db8::2]:52000 [2606:4700:4700::1111]:443 users:((\"curl\",pid=1,fd=4)) ino:9\n\
\t cubic bytes_sent:1 bytes_received:2\n\
ESTAB 0 0 [fe80::1%eth0]:52001 [fe80::2%eth0]:22 users:((\"ssh\",pid=2,fd=4)) ino:10\n\
\t cubic bytes_sent:1 bytes_received:2\n";
            let s = parse_ss(text);
            assert_eq!(
                s[0].remote,
                Some(("2606:4700:4700::1111".parse().unwrap(), 443))
            );
            assert_eq!(s[1].remote, Some(("fe80::2".parse().unwrap(), 22)));
        }

        /// Without `-e` there is no inode; the pid keeps the sample usable.
        #[test]
        fn ss_without_inode_falls_back_to_the_pid() {
            let text = "ESTAB 0 0 10.0.0.2:443 1.1.1.1:443 users:((\"curl\",pid=254,fd=4))\n\t cubic bytes_sent:10 bytes_received:20\n";
            let s = parse_ss(text);
            assert_eq!(s.len(), 1);
            assert_eq!(s[0].key, 254);
        }

        /// Verbatim `ss -tinpH` output from iproute2, so the parser is pinned to
        /// the real format rather than an idealised one. Note `retrans:` is
        /// absent here — ss omits it entirely when nothing has been retransmitted.
        #[test]
        fn real_ss_output_parses() {
            let text = concat!(
                "ESTAB 98322  0      172.17.0.3:42636 172.66.0.218:443 ",
                "users:((\"curl\",pid=254,fd=4))\n",
                "\t cubic wscale:7,7 rto:221 rtt:20.175/16.06 ato:40 mss:65483 ",
                "pmtu:65535 rcvmss:11584 advmss:65483 cwnd:10 bytes_sent:1786 ",
                "bytes_acked:1787 bytes_received:112531 segs_out:15 segs_in:24 ",
                "data_segs_out:3 data_segs_in:20 send 259659975bps lastsnd:3856 ",
                "lastrcv:3745 lastack:650 pacing_rate 519313512bps delivered:4 ",
                "app_limited rcv_rtt:69.727 rcv_space:65495 minrtt:0.069\n"
            );
            let s = parse_ss(text);
            assert_eq!(s.len(), 1);
            assert_eq!(s[0].name, "curl");
            assert_eq!(s[0].pid, 254);
            assert_eq!(s[0].bytes_out, 1786);
            // bytes_acked sits right next to bytes_sent and must not be read.
            assert_eq!(s[0].bytes_in, 112531);
            assert_eq!(s[0].retx, 0);
            assert_eq!(
                s[0].key, 254,
                "no ino: in this capture, so it keys on the pid"
            );
        }

        #[test]
        fn sockets_without_a_process_are_skipped() {
            // Without -p, or for another user's socket, there is no users:(()).
            let text = "ESTAB 0 0 10.0.0.2:443 1.1.1.1:443\n\t cubic bytes_sent:10\n";
            assert!(parse_ss(text).is_empty());
        }
    }
}

#[cfg(test)]
mod endpoint_tests {
    use super::parse_endpoint;

    #[test]
    fn resolv_conf_search_and_domain_both_count() {
        let text = "# macOS configd\nnameserver 192.168.1.4\nsearch thorpevillage.local. corp.example\ndomain thorpevillage.local\nnameserver 172.64.36.1\n";
        assert_eq!(
            super::parse_resolv_search(text),
            vec!["thorpevillage.local", "corp.example"],
            "order kept, trailing dot dropped, duplicate folded"
        );
        assert!(super::parse_resolv_search("nameserver 1.1.1.1\n").is_empty());
    }

    #[test]
    fn every_printed_endpoint_shape_parses() {
        assert_eq!(
            parse_endpoint("1.2.3.4:443"),
            Some(("1.2.3.4".parse().unwrap(), 443))
        );
        assert_eq!(
            parse_endpoint("[2606:4700::1111]:443"),
            Some(("2606:4700::1111".parse().unwrap(), 443))
        );
        // nettop's dotted v6 port.
        assert_eq!(
            parse_endpoint("::1.8021"),
            Some(("::1".parse().unwrap(), 8021))
        );
        assert_eq!(
            parse_endpoint("fe80::1%en0.5353"),
            Some(("fe80::1".parse().unwrap(), 5353))
        );
        // Wildcards and junk are not endpoints.
        assert_eq!(parse_endpoint("*:*"), None);
        assert_eq!(parse_endpoint("*.*"), None);
        assert_eq!(parse_endpoint(""), None);
        assert_eq!(parse_endpoint("nas.local:445"), None);
    }
}
