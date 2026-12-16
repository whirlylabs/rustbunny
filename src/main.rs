//! rustbunny, the successor to PortBunny: finds the live hosts among the given addresses and
//! networks and scans their TCP ports. Discovery sends ARP on our own segments and IP probes
//! elsewhere; the probe a host answers becomes its first trigger. The scan sends each
//! host's ports in batches that end with a trigger, and paces the batches on each path by
//! whether the triggers come back. Hosts without a trigger of their own borrow one from a
//! host on the same path. Each open port is printed when its first SYN-ACK arrives. With
//! --probe, rustbunny only lists the live hosts and what showed each one alive. Findings go
//! to standard output, one per line with the host first; everything else goes to standard
//! error. Targets come from the command line, from a file, or from standard input.

use rustbunny::cli;
use rustbunny::discover::{self, arp, ip, Found, IpTarget, Plan, Timing};
use rustbunny::output;
use rustbunny::probe::matcher::{Purpose, Reply};
use rustbunny::probe::prober::{Prober, Received};
use rustbunny::scan::ports;
use rustbunny::scan::rate_limit::RateLimit;
use rustbunny::scan::scheduler::{self, Event, Outgoing, Packet, Scheduler, Target};
use rustbunny::scan::selection::{self, Selection};
use rustbunny::system::route::Router;
use rustbunny::targets::spec::{self, Spec};
use rustbunny::targets::{list, resolve, Targets};
use clap::error::ErrorKind;
use clap::{CommandFactory, Parser};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, IsTerminal};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

/// The name in large letters, above the help and at the start of each run.
const BANNER: &str = include_str!("banner.txt");

/// Port Scanner (TCP)
#[derive(Parser)]
#[command(version, before_help = BANNER)]
struct Arguments {
    /// Addresses, networks in CIDR notation or host names, e.g. 198.51.100.5,
    /// 198.51.100.0/24 or www.example.com. Without them and without --list, they are read
    /// from standard input, one per line.
    targets: Vec<String>,

    /// A file of targets, one per line.
    #[arg(short = 'l', long = "list", value_name = "FILE")]
    list: Option<PathBuf>,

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

    /// Write each open port as a line of JSON, as naabu's -json does.
    #[arg(short = 'j', long = "json")]
    json: bool,

    /// Do not print the banner at the start.
    #[arg(long = "no-banner")]
    no_banner: bool,
}

impl Arguments {
    fn output_format(&self) -> output::Format {
        if self.json {
            output::Format::JsonLines
        } else {
            output::Format::HostPort
        }
    }
}

/// The exit code after showing the help for missing targets, as clap uses for usage errors.
const USAGE_ERROR: u8 = 2;

fn main() -> ExitCode {
    let arguments = parse_arguments();
    let targets = match gather_targets(&arguments) {
        Ok(targets) => targets,
        Err(problem) => return cli::finish("rustbunny", Err(problem)),
    };
    if targets.is_empty() {
        show_help();
        return ExitCode::from(USAGE_ERROR);
    }
    cli::finish("rustbunny", run(&arguments, &targets))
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

/// The targets on the command line and in the list. Without either, those on standard
/// input, unless it is a terminal: then nobody is about to type targets into it.
fn gather_targets(arguments: &Arguments) -> Result<Vec<String>, String> {
    let mut targets = arguments.targets.clone();
    if let Some(path) = &arguments.list {
        targets.extend(read_list(path)?);
    }
    let given = !arguments.targets.is_empty() || arguments.list.is_some();
    if !given && !io::stdin().is_terminal() {
        targets.extend(read_standard_input()?);
    }
    Ok(targets)
}

fn read_list(path: &Path) -> Result<Vec<String>, String> {
    let text = fs::read_to_string(path).map_err(|error| format!("cannot read {}: {error}", path.display()))?;
    Ok(list::parse(&text))
}

fn read_standard_input() -> Result<Vec<String>, String> {
    let text = io::read_to_string(io::stdin()).map_err(|error| format!("cannot read standard input: {error}"))?;
    Ok(list::parse(&text))
}

/// The help on standard error, after a blank line, as for a command line without arguments.
fn show_help() {
    let help = Arguments::command().render_help();
    eprintln!();
    if io::stderr().is_terminal() {
        eprint!("{}", help.ansi());
    } else {
        eprint!("{help}");
    }
}

fn run(arguments: &Arguments, specs: &[String]) -> Result<(), String> {
    if !arguments.no_banner {
        eprintln!("\n{BANNER}");
    }
    let ports = ports::parse(&arguments.ports)?;
    let targets = parse_targets(specs)?;
    let started = Instant::now();
    let plan = plan(&targets.addresses())?;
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
    let printer = Printer { format: arguments.output_format(), targets: &targets };
    let tally = scan(selection.targets, sources, ports, arguments.max_rate, &printer)?;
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

/// The targets to scan. Host names are resolved here. A name without an IPv4 address is
/// reported and left out, and the scan goes on with the other targets.
fn parse_targets(specs: &[String]) -> Result<Targets, String> {
    let mut targets = Targets::default();
    for text in specs {
        match spec::parse(text)? {
            Spec::Network(network) => targets.add_network(&network),
            Spec::Name(name) => add_name(&mut targets, &name),
        }
    }
    Ok(targets)
}

fn add_name(targets: &mut Targets, name: &str) {
    match resolve::ipv4_addresses(name) {
        Ok(addresses) if addresses.is_empty() => {
            eprintln!("rustbunny: {name}: not scanned: it has no IPv4 address");
        }
        Ok(addresses) => targets.add_name(name, &addresses),
        Err(error) => eprintln!("rustbunny: {name}: not scanned: {error}"),
    }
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

/// Writes open ports in the chosen format, under the addresses and names they were given by.
struct Printer<'a> {
    format: output::Format,
    targets: &'a Targets,
}

impl Printer<'_> {
    /// One line for each way the address was given: as an address, and by each of its names.
    fn print_open_port(&self, address: Ipv4Addr, port: u16) {
        if self.targets.is_given_as_address(address) {
            println!("{}", output::open_port(self.format, address, None, port));
        }
        for name in self.targets.names(address) {
            println!("{}", output::open_port(self.format, address, Some(name), port));
        }
    }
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
    printer: &Printer,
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
        report_events(scheduler.take_events(), printer, &mut tally);
        let wait = time_to_wait(&scheduler, limit.as_mut());
        take_answers(&mut scheduler, &answers, wait)?;
        report_events(scheduler.take_events(), printer, &mut tally);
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

/// Each open port goes to standard output as one line in the chosen format as soon as its
/// first SYN-ACK arrives.
fn report_events(events: Vec<Event>, printer: &Printer, tally: &mut Tally) {
    for event in events {
        match event {
            Event::Open { host, port } => {
                tally.open_ports += 1;
                printer.print_open_port(host, port);
            }
            Event::Finished { .. } => {
                tally.scanned += 1;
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
