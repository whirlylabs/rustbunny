//! rustbunny, the successor to PortBunny: finds the live hosts among the given addresses and
//! networks and scans their TCP ports. Discovery sends ARP on our own segments and IP probes
//! elsewhere; the probe a host answers becomes its first trigger. The scan sends each
//! host's ports in batches that end with a trigger, and paces the batches on each path by
//! whether the triggers come back. Hosts without a trigger of their own borrow one from a
//! host on the same path. When a host is done, its open ports are printed. With --probe,
//! rustbunny only lists the live hosts and what showed each one alive. Findings go to
//! standard output, one per line with the host first; everything else goes to standard
//! error.

use rustbunny::cli;
use rustbunny::discover::{self, arp, ip, Found, IpTarget, Plan, Timing};
use rustbunny::probe::matcher::{Purpose, Reply};
use rustbunny::probe::prober::{Prober, Received};
use rustbunny::scan::ports;
use rustbunny::scan::progress::PortState;
use rustbunny::scan::rate_limit::RateLimit;
use rustbunny::scan::scheduler::{self, Event, Outgoing, Packet, Scheduler, Target};
use rustbunny::scan::selection::{self, Selection};
use rustbunny::system::route::Router;
use rustbunny::targets::spec;
use clap::error::ErrorKind;
use clap::Parser;
use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
use std::process::ExitCode;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

/// The name in large letters, above the help and at the start of each run.
const BANNER: &str = include_str!("banner.txt");

/// Port Scanner (TCP)
#[derive(Parser)]
#[command(version, before_help = BANNER, arg_required_else_help = true)]
struct Arguments {
    /// Addresses or networks in CIDR notation, e.g. 198.51.100.5 or 198.51.100.0/24.
    #[arg(required = true)]
    targets: Vec<String>,

    /// Ports: "22,80,8000-8100", or "-" for all.
    #[arg(short, long, default_value = "1-1024", allow_hyphen_values = true)]
    ports: String,

    /// Also scan hosts that did not respond to probes.
    #[arg(long = "scan-all")]
    scan_silent: bool,

    /// Only probe, do not scan.
    #[arg(long = "probe")]
    sweep_only: bool,

    /// Packets per second at most [default: no limit].
    #[arg(long, value_parser = clap::value_parser!(u32).range(1..))]
    max_rate: Option<u32>,

    /// Do not print the banner at the start.
    #[arg(long = "no-banner")]
    no_banner: bool,
}

fn main() -> ExitCode {
    let arguments = parse_arguments();
    cli::finish("rustbunny", run(&arguments))
}

/// The command line's arguments. The help, and any error, ends the program; the help comes
/// after a blank line that sets the banner off from the command line.
fn parse_arguments() -> Arguments {
    Arguments::try_parse().unwrap_or_else(|error| {
        let is_help = matches!(error.kind(), ErrorKind::DisplayHelp | ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand);
        if is_help && error.use_stderr() {
            eprintln!();
        } else if is_help {
            println!();
        }
        error.exit()
    })
}

fn run(arguments: &Arguments) -> Result<(), String> {
    if !arguments.no_banner {
        eprintln!("\n{BANNER}");
    }
    let ports = ports::parse(&arguments.ports)?;
    let addresses = parse_targets(&arguments.targets)?;
    let started = Instant::now();
    let plan = plan(&addresses)?;
    let mut rate = discover::RATE;
    if let Some(max_rate) = arguments.max_rate {
        rate = rate.min(max_rate);
    }
    let sweep = discover::Settings {
        rate,
        rounds: 1 + discover::RETRIES,
        wait: Timing::Measured,
        spacing: Timing::Measured,
    };
    let arp_found = arp_sweeps(&plan, &sweep)?;
    if arguments.sweep_only {
        let mut found = ip_sweep(&plan.ip_targets, &arp_found, &sweep)?;
        found.extend(arp_found);
        print_live_hosts(&found, &plan);
        return Ok(());
    }
    let ip_targets = discover::ip_targets_for_scan(&plan, &arp_found);
    let ip_found = ip_sweep(&ip_targets, &arp_found, &sweep)?;
    let selection = selection::select(&plan, &arp_found, &ip_found, arguments.scan_silent);
    print_first_triggers(&selection.targets, &ip_found);
    report_selection(&plan, &selection);
    let sources = ip_targets.iter().map(|target| (target.address, target.source)).collect();
    let tally = scan(selection.targets, sources, ports, arguments.max_rate)?;
    let mut line = format!(
        "{} hosts scanned in {:.2} s, {} open ports",
        tally.scanned,
        started.elapsed().as_secs_f64(),
        tally.open_ports
    );
    if tally.not_scanned > 0 {
        line += &format!("; {} hosts not scanned", tally.not_scanned);
    }
    eprintln!();
    eprintln!("{line}");
    Ok(())
}

fn parse_targets(specs: &[String]) -> Result<BTreeSet<Ipv4Addr>, String> {
    let mut addresses = BTreeSet::new();
    for text in specs {
        addresses.extend(spec::parse(text)?.addresses());
    }
    Ok(addresses)
}

fn plan(addresses: &BTreeSet<Ipv4Addr>) -> Result<Plan, String> {
    let mut router = Router::open().map_err(|error| format!("cannot ask the kernel for routes: {error}"))?;
    discover::plan(addresses, &mut router).map_err(|error| error.to_string())
}

fn arp_sweeps(plan: &Plan, settings: &discover::Settings) -> Result<Found, String> {
    let mut found = Found::new();
    for segment in &plan.segments {
        eprint!("ARP sweep of {} addresses on {} ... ", segment.targets.len(), segment.interface);
        let alive = arp::sweep(segment, settings).map_err(needs_raw)?;
        eprintln!("{} alive", alive.len());
        found.extend(alive);
    }
    Ok(found)
}

/// The hosts that answer, and the probe each answered first: before a scan, their
/// first triggers. Hosts ARP found get the probes too, for their triggers, but the
/// progress line counts only the addresses the sweep looks for.
fn ip_sweep(targets: &[IpTarget], arp_found: &Found, settings: &discover::Settings) -> Result<Found, String> {
    if targets.is_empty() {
        return Ok(Found::new());
    }
    let searched = targets.iter().filter(|target| !arp_found.contains_key(&target.address)).count();
    if searched > 0 {
        eprint!("IP sweep of {searched} addresses ... ");
    }
    let answered = ip::sweep(targets, settings).map_err(needs_raw)?;
    if searched > 0 {
        let alive = answered.keys().filter(|address| !arp_found.contains_key(address)).count();
        eprintln!("{alive} alive");
    }
    Ok(answered)
}

fn print_live_hosts(found: &Found, plan: &Plan) {
    eprintln!();
    print!("{}", discover::report::hosts(found));
    eprint!("{}", discover::report::notes(found, plan));
}

fn print_first_triggers(targets: &[Target], ip_found: &Found) {
    if targets.is_empty() {
        return;
    }
    eprintln!();
    eprintln!("Triggers:");
    for target in targets {
        let trigger = discover::report::first_trigger(ip_found.get(&target.address));
        eprintln!("  {:<16} {trigger}", target.address.to_string());
    }
    eprintln!();
}

fn report_selection(plan: &Plan, selection: &Selection) {
    let mut line = format!("Scanning {} hosts", selection.targets.len());
    if !selection.silent.is_empty() {
        line += " (use --scan-all to scan silent hosts as well)";
    }
    eprintln!("{line}");
    if !plan.no_route.is_empty() {
        eprintln!("No route to {} addresses.", plan.no_route.len());
    }
    eprintln!();
}

/// What the scan did, for the last line.
#[derive(Default)]
struct Tally {
    scanned: usize,
    not_scanned: usize,
    open_ports: usize,
}

/// How much a capped scan may send at once after a pause: this long at the rate, and at
/// least one batch.
const BURST: Duration = Duration::from_millis(10);

fn scan(
    targets: Vec<Target>,
    sources: BTreeMap<Ipv4Addr, Ipv4Addr>,
    ports: Vec<u16>,
    max_rate: Option<u32>,
) -> Result<Tally, String> {
    let (sender, answers) = mpsc::channel();
    let deliver = move |received: Received| sender.send(received).is_ok();
    let prober = Prober::open(sources, deliver).map_err(needs_raw)?;
    let mut scheduler = Scheduler::new(targets, ports, scheduler::Settings::default());
    let mut limit = max_rate.map(|rate| new_rate_limit(rate, scheduler.batch_packets()));
    let mut tally = Tally::default();
    while !scheduler.finished() {
        let now = Instant::now();
        scheduler.check(now);
        let budget = match &mut limit {
            Some(limit) => limit.available(now),
            None => usize::MAX,
        };
        let packets = scheduler.send(now, budget);
        if let Some(limit) = &mut limit {
            limit.spend(packets.len());
        }
        for packet in packets {
            send(&prober, packet);
        }
        report_events(scheduler.take_events(), &mut tally);
        let wait = time_to_wait(&scheduler, limit.as_mut());
        take_answers(&mut scheduler, &answers, wait)?;
        report_events(scheduler.take_events(), &mut tally);
    }
    Ok(tally)
}

fn new_rate_limit(rate: u32, batch_packets: usize) -> RateLimit {
    let burst = (f64::from(rate) * BURST.as_secs_f64()) as usize;
    RateLimit::new(rate, burst.max(batch_packets), Instant::now())
}

/// Until the next batch's time is up, or until the rate limit lets the next batch go
/// out, whichever comes first.
fn time_to_wait(scheduler: &Scheduler, limit: Option<&mut RateLimit>) -> Duration {
    let now = Instant::now();
    let until_deadline = scheduler.deadline().map(|deadline| deadline.saturating_duration_since(now));
    let mut until_allowed = None;
    if let Some(limit) = limit {
        let wait = limit.wait_for(scheduler.batch_packets(), now);
        if !wait.is_zero() {
            until_allowed = Some(wait);
        }
    }
    match (until_deadline, until_allowed) {
        (Some(deadline), Some(allowed)) => deadline.min(allowed),
        (Some(deadline), None) => deadline,
        (None, Some(allowed)) => allowed,
        (None, None) => Duration::ZERO,
    }
}

fn send(prober: &Prober, packet: Packet) {
    match packet.outgoing {
        Outgoing::Port(port) => prober.send_port_probe(packet.to, port),
        Outgoing::Trigger { batch, trigger } => prober.send(packet.to, trigger, Purpose::Scan, batch),
    }
}

/// Waits up to `wait` for an answer, then takes all that have arrived.
fn take_answers(scheduler: &mut Scheduler, answers: &Receiver<Received>, wait: Duration) -> Result<(), String> {
    match answers.recv_timeout(wait) {
        Ok(received) => take(scheduler, received),
        Err(RecvTimeoutError::Timeout) => return Ok(()),
        Err(RecvTimeoutError::Disconnected) => return Err("the threads reading answers stopped".into()),
    }
    while let Ok(received) = answers.try_recv() {
        take(scheduler, received);
    }
    Ok(())
}

fn take(scheduler: &mut Scheduler, received: Received) {
    match received.reply {
        Reply::Port { port, open } => scheduler.port_answered(received.address, port, open),
        Reply::Trigger { batch, purpose: Purpose::Scan, .. } => scheduler.trigger_answered(batch, received.address, received.at),
        Reply::Trigger { purpose: Purpose::Discovery, .. } | Reply::Unreachable { .. } => {}
    }
}

/// A host's open ports go to standard output when it is done, one "HOST PORT" per line.
fn report_events(events: Vec<Event>, tally: &mut Tally) {
    for event in events {
        match event {
            Event::Finished { host } => {
                tally.scanned += 1;
                for (port, state) in host.results() {
                    if *state == PortState::Open {
                        tally.open_ports += 1;
                        println!("{} {port}", host.address());
                    }
                }
            }
            Event::NotScanned { host } => {
                tally.not_scanned += 1;
                eprintln!("rustbunny: {host}: not scanned: neither it nor another host on its path answered a probe that can end a batch");
            }
        }
    }
}

fn needs_raw(error: std::io::Error) -> String {
    format!("cannot open the sockets to probe with: {error} (needs CAP_NET_RAW)")
}
