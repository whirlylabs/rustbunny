# rustbunny

<p align="center"><img src="docs/logo.jpg" alt="rustbunny" width="200"></p>

rustbunny is a TCP SYN port scanner for IPv4 networks and the successor to
[PortBunny](https://www.youtube.com/watch?v=fDlemORJHC0). It
discovers the live hosts in the given address ranges and scans their ports in parallel.

Widely used port scanners base their congestion control on the answers to their probes. They
count a lost probe as a sign of congestion and slow down sharply, often for every host
scanned at the same time. Yet many hosts and firewalls simply limit how many answers they
send. On hosts that filter most of their ports, so few answers come back that the scanners
hardly speed up at all. Both make scans much slower than they need to be. **This was true 20
years ago, and it is true today.** PortBunny's algorithm addresses this, and rustbunny ports
this idea to userspace - where it should have always been.

At its core is congestion control for port scanning that also works on hosts that filter
most of their ports. A filtered port gives no feedback: a probe without an answer may have
been dropped by a firewall or lost on the way. rustbunny therefore ends every batch of
probes with a trigger, a probe the host is known to answer. A returning trigger confirms
that the batch was delivered. A lost trigger signals congestion: it shrinks the congestion
window of the path or the host, and the batch's unanswered ports are sent again. Hosts
without a trigger of their own borrow one from another host on the same path. As losses
come in bursts, the unanswered ports of the batches sent just before and after a lost one
are sent again as well.

The idea of triggers comes from PortBunny by Fabian Yamaguchi and Felix Lindner (Recurity
Labs), presented at the 24th Chaos Communication Congress in 2007
([video](https://media.ccc.de/v/24c3-2131-en-port_scanning_improved),
[slides](https://www.recurity-labs.com/research/24c3PortBunnySlides.pdf)) and at DEF CON 16
in 2008 ([video](https://www.youtube.com/watch?v=fDlemORJHC0),
[slides](https://media.defcon.org/DEF%20CON%2016/DEF%20CON%2016%20presentations/DEF%20CON%2016%20-%20yamaguchi-fx.pdf)).

Linux only.

## Use

```bash
rustbunny 192.0.2.0/24                   # live hosts, then ports 1-1024 on each
rustbunny 192.0.2.0/24 -p -              # all 65535 ports
rustbunny 192.0.2.7 -p 22,80,8000-8100   # chosen ports
rustbunny www.example.com -p 80,443      # a host name
rustbunny 192.0.2.0/24 --probe           # only find the live hosts
```

A target is an IPv4 address, a network in CIDR notation from /16 to /32, or a host name.

Options:

- `-p, --ports`: ports to scan, such as `22,80,8000-8100`, or `-` for all. The default is `1-1024`.
- `--scan-all`: also scan hosts that did not answer any probe.
- `--probe`: only find the live hosts, and say what showed each one alive.
- `--max-rate`: at most this many packets per second. By default there is no limit.
- `-j, --json`: write each open port as a line of JSON such as
  `{"ip":"192.0.2.7","port":22}`. The format matches naabu's, so tools that read naabu's
  output can read rustbunny's.
- `-l, --list`: read targets from a file with one target per line.

Without targets on the command line and without `--list`, rustbunny reads targets from
standard input, one per line. This lets it take them from another tool, as in
`cat targets.txt | rustbunny`. Blank lines and lines that start with `#` are skipped.

As soon as a port's first SYN-ACK arrives, rustbunny prints it to standard output as a line
such as `192.0.2.7:22`. Tools like httpx and nuclei can read this output directly. Progress
and the summary go to standard error.

## Install

rustbunny needs one privilege, `CAP_NET_RAW`, for its raw sockets. Run it as root, or
give the binary the capability once and run it as any user.

### Docker

```bash
docker run --rm --network host ghcr.io/whirlylabs/rustbunny
```

`--network host` lets rustbunny see the host's interfaces and routes, VPNs included. The
image holds nothing but the binary. Docker grants `CAP_NET_RAW` to a container's root by
default, so no further options are needed. To pass targets on standard input, add `-i`:

```bash
cat targets.txt | docker run --rm -i --network host ghcr.io/whirlylabs/rustbunny
```

### Static binary

Each release comes with a statically linked binary that runs on any Linux:

```bash
curl -fLO https://github.com/whirlylabs/rustbunny/releases/latest/download/rustbunny-x86_64-linux
curl -fLO https://github.com/whirlylabs/rustbunny/releases/latest/download/SHA256SUMS
sha256sum -c SHA256SUMS
sudo install rustbunny-x86_64-linux /usr/local/bin/rustbunny
sudo setcap cap_net_raw+ep /usr/local/bin/rustbunny
```

### With Rust

```bash
cargo install --locked --git https://github.com/whirlylabs/rustbunny
sudo setcap cap_net_raw+ep ~/.cargo/bin/rustbunny
```

### From source

The Dockerfile builds the image or the static binary from a clone:

```bash
git clone https://github.com/whirlylabs/rustbunny.git && cd rustbunny
docker build --tag rustbunny .
docker build --target binary --output dist .
```

## Development

With Rust, `cargo test`. Without it, the Dockerfile runs the tests:

```bash
docker build --target test .
```

GitHub Actions runs the same on every push to master and on pull requests.

## Releases

Raise `version` in `Cargo.toml` and commit, then tag that commit and push the tag:

```bash
git tag v0.2.0 && git push origin v0.2.0
```

GitHub Actions then publishes the image `ghcr.io/whirlylabs/rustbunny` (tagged with the
version and `latest`) and a release with the static binary `rustbunny-x86_64-linux` and
its checksum in `SHA256SUMS`. A tag that doesn't match the version in `Cargo.toml` stops
the release.

## License

Copyright 2026 Whirly Labs (Pty) Ltd. Apache License 2.0, see [LICENSE](LICENSE) and
[NOTICE](NOTICE).
