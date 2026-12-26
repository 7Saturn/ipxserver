# ipxserver – C# port

A standalone IPX server for DOSBox (IPX tunnelled over UDP), ported from
[`perl/ipxserver.pl`](../perl/ipxserver.pl) to C# / .NET 10. It runs on Windows
and Linux from the same source code and is shipped as a single executable file
that needs no installed .NET runtime.

The port follows the Perl script function by function; every C# method names
its Perl counterpart in a comment. Two things were changed on purpose:

* **The main loop no longer blocks.** The Perl script waited in `recv()` until
  a packet arrived, however long that took, so idle clients and expired
  penalties were only dealt with when traffic happened to come in. The C#
  server waits for a packet for at most one second. If none arrives, it does a
  round without payload and only performs the housekeeping (idle sessions,
  penalty times, pending signals).
* **IPv4 and IPv6.** The server opens one UDP socket per IP version. The two
  ports can be chosen independently (`-p` and `-P`). All clients are in the
  same IPX network, so an IPv4 client and an IPv6 client can play together.

Beyond the Perl script, several servers can be joined into a **federation**:
each server serves the clients near it, and clients of all servers see each
other as if they were on one server. See
[Federation of several servers](#federation-of-several-servers).

All other deviations are listed in [Differences to the Perl version](#differences-to-the-perl-version).
Changes between versions of the port are recorded in [CHANGELOG.md](CHANGELOG.md).

## Contents

1. [Repository layout](#repository-layout)
2. [Setting up the development environment](#setting-up-the-development-environment)
3. [Building](#building)
4. [Automatic releases with GitHub Actions](#automatic-releases-with-github-actions)
5. [Running the server](#running-the-server)
6. [Federation of several servers](#federation-of-several-servers)
7. [Port 213 on Linux without running as root](#port-213-on-linux-without-running-as-root)
8. [Differences to the Perl version](#differences-to-the-perl-version)

## Repository layout

```
.github/workflows/ci.yml        build + tests on every push (Linux and Windows)
.github/workflows/release.yml   builds and publishes a release for every tag v*
.vscode/                        tasks, debugger and extension settings for VS Code
csharp/
  global.json                   pins the .NET SDK version (10.0.x)
  Directory.Build.props         settings shared by all projects, version number
  CHANGELOG.md                  changes between versions of the port
  ipxserver.slnx                solution (server + tests)
  build.sh / build.ps1          build the release binaries for all platforms
  contrib/ipxserver.service     systemd unit
  src/ipxserver/                the server
    Program.cs                    start-up/shutdown sequence, signal handlers
    Options.cs                    command line options, exit codes
    HelpText.cs                   texts for --help and --man
    Log.cs                        log file and syslog
    Privileges.cs                 dropping root privileges (Unix)
    IpxDatagram.cs                IPX constants, packet decoding, client record
    NodePrefix.cs                 node prefix of the server (first 4 bytes of client nodes)
    Server.cs                     sockets, main loop, all of the server logic
    Server.Federation.cs          the federation part of the main loop
    Federation/                   partner servers
      FederationHub.cs              threads, events and commands, wake-up socket
      PeerLink.cs                   one thread per partner: connection, heartbeat, reconnecting
      Listener.cs                   accept thread, pre-filter, handshakes
      ControlProtocol.cs            TCP messages and handshake
      LinkPackets.cs                UDP probes and fragments
      PeerConfig.cs                 partner file
      Crypto.cs                     SHA-256, HMAC-SHA256, random numbers
  tests/ipxserver.Tests/        unit and integration tests
```

## Setting up the development environment

Three things are needed: Git, the **.NET 10 SDK**, and (optionally) Visual
Studio Code with the C# extension. No other tools, compilers or libraries are
required; cross-building for the other platforms works out of the box.

### Windows

In a terminal (PowerShell or cmd):

```
winget install Git.Git
winget install Microsoft.DotNet.SDK.10
winget install Microsoft.VisualStudioCode
```

Open a **new** terminal afterwards (so the changed `PATH` is picked up) and
check with `dotnet --version`; it must print `10.0.` followed by some number.

Without winget: download and run the installers from
<https://dotnet.microsoft.com/download/dotnet/10.0> (".NET SDK x64") and
<https://code.visualstudio.com>.

### Linux

Ubuntu 24.04 and newer have the SDK in their own package sources:

```
sudo apt update
sudo apt install git dotnet-sdk-10.0
```

Fedora: `sudo dnf install git dotnet-sdk-10.0`. For Debian and other
distributions see <https://learn.microsoft.com/dotnet/core/install/linux>; the
method which works everywhere, without root rights, is Microsoft's install
script:

```
curl -sSL https://dot.net/v1/dotnet-install.sh | bash -s -- --channel 10.0
echo 'export PATH="$HOME/.dotnet:$PATH"' >> ~/.bashrc    # then open a new shell
```

Check with `dotnet --version`. Visual Studio Code: `sudo snap install code --classic`
or the package from <https://code.visualstudio.com>.

### Visual Studio Code (both systems)

Open the **root folder of the repository** (not `csharp/`) in VS Code. It will
offer to install the recommended extension; accept, or install it by hand:

```
code --install-extension ms-dotnettools.csharp
```

Only this extension ("C#") is needed. It provides IntelliSense and the
debugger. The additional "C# Dev Kit" is not required.

The first build downloads a few packages from nuget.org, so internet access is
needed once.

## Building

### In Visual Studio Code

| Action | How |
| --- | --- |
| Build (debug) | `Ctrl+Shift+B` |
| Run in the debugger | `F5` — starts the server on the ports 2130 (IPv4) and 2131 (IPv6), so no special rights are needed |
| Run the tests | *Terminal → Run Task… → test* |
| Run without debugger | *Terminal → Run Task… → run* |
| Release binary for one platform | *Terminal → Run Task… → publish win-x64* / *publish linux-x64* / *publish linux-arm64* |
| Release binaries for all platforms | *Terminal → Run Task… → publish all* |

The tasks are defined in `.vscode/tasks.json`. Each one just calls the `dotnet`
command line shown in the next section.

### On the console

The commands are the same on Windows and Linux. Run them in the folder `csharp`.

```
dotnet build                                  # debug build of server and tests
dotnet run --project tests/ipxserver.Tests    # run the tests
dotnet run --project src/ipxserver -- -n -p 2130 -P 2131 -L ipxserver-debug.log
                                              # start the server from the sources
```

Release binaries (`-r` selects the target platform, any platform can be built
on any platform):

```
dotnet publish src/ipxserver -c Release -r win-x64     -o dist/win-x64
dotnet publish src/ipxserver -c Release -r linux-x64   -o dist/linux-x64
dotnet publish src/ipxserver -c Release -r linux-arm64 -o dist/linux-arm64
dotnet publish src/ipxserver -c Release -r linux-arm   -o dist/linux-arm
```

The result is one file, `dist/<platform>/ipxserver` (or `ipxserver.exe`), of
about 14 MB. It contains the .NET runtime; the target machine needs nothing
installed. Other platforms work the same way, e.g. `win-arm64` or
`linux-musl-x64` (Alpine Linux).

To build everything at once, including a test run first:

```
./build.sh                  # Linux
.\build.ps1                 # Windows (PowerShell)
```

`./build.sh --help` and `Get-Help .\build.ps1` list the options (version
number, selection of platforms). A Linux binary built on Windows loses its
"executable" flag on the way; run `chmod +x ipxserver` once on the Linux
machine.

### Tests

The tests are a plain console program without any test framework, so they
need nothing but the SDK. They contain unit tests and integration tests which
start a real server on the loopback interface and talk to it like DOSBox
clients, via IPv4 and IPv6 (the IPv6 test is skipped on machines without IPv6).
The exit code is 0 if everything passed.

### Version number

The version is defined in `csharp/Directory.Build.props` (`<Version>`) and can
be overridden per build with `-p:Version=2.1.0` (`build.sh --version 2.1.0`).
`ipxserver -V` prints it.

## Automatic releases with GitHub Actions

Two workflows are included; they need no configuration or secrets.

**`ci.yml`** builds the project and runs the tests on a Linux and a Windows
machine of GitHub, for every push to `master` and every pull request which
touches `csharp/`.

**`release.yml`** creates a release. To trigger it, push a tag consisting of a
`v` and the version number:

```
git tag v2.0.0
git push origin v2.0.0
```

On GitHub's servers the workflow then

1. installs the .NET SDK demanded by `csharp/global.json` (`actions/setup-dotnet`),
2. runs the tests on Linux and Windows,
3. runs `csharp/build.sh --package --version 2.0.0`, which builds the binaries
   for `win-x64`, `linux-x64`, `linux-arm64` and `linux-arm` and packs them
   (`.zip` for Windows, `.tar.gz` for Linux, each with this README; the Linux
   ones with the systemd unit as well),
4. creates the GitHub release `v2.0.0` and attaches the archives and a
   `SHA256SUMS.txt`.

The workflow can also be started by hand (*Actions → Release → Run workflow*).
In that case no release is created; the archives can be downloaded from the
page of the workflow run ("Artifacts") instead. This is handy for trying it
out.

Should the creation of the release fail with a permission error, check
*Settings → Actions → General → Workflow permissions* of the repository; the
workflow requests write access for itself, but an organisation policy can
forbid that.

## Running the server

Take the archive for the platform from the release page (or the file from
`dist/` after building) and unpack it. There is nothing to install.

```
ipxserver [options]
```

| Option | Meaning |
| --- | --- |
| `-p num`, `--port=num` | UDP port for IPv4 (default 213) |
| `-P num`, `--port6=num` | UDP port for IPv6 (default: same as `-p`) |
| `-4`, `--ipv4-only` | listen on IPv4 only |
| `-6`, `--ipv6-only` | listen on IPv6 only |
| `-i secs`, `--idle=secs` | remove clients which were idle for this long (default 1800) |
| `-L file`, `--logfile=file` | log file (default `/var/log/ipxserver.log`, Windows: `%ProgramData%\ipxserver\ipxserver.log`) |
| `-n`, `--no-fork` | additionally print the log messages to the terminal |
| `-v` / `-q` | more / less verbose, may be given several times |
| `-u user`, `--user=user` | Unix: user to switch to when started as root (default `nobody`) |
| `-l num`, `--log=num` | Unix: syslog facility `local0`…`local7` (default 0) |
| `-h`, `--man`, `-V` | help, manual, version |
| `--server-id=name` | federation: this server's ID |
| `--peers=file` | federation: the partner file; without it there is no federation |
| `--fed-port=num` | federation: TCP port for partner connections (default: same as `-p`) |
| `--node-prefix=hex8` | node prefix, overriding the one derived from the server ID |
| `--peer-max-nodes=num` | federation: most clients a partner may announce (default 4096, 0 = no limit) |
| `--peer-max-rate=num` | federation: most packets per second from a partner (default 2000, 0 = no limit) |
| `--generate-secret` | print a new pair secret for the partner file and exit |

The federation options are explained in
[Federation of several servers](#federation-of-several-servers).

A quick trial on any system, without special rights:

```
ipxserver -n -v -p 2130 -P 2131 -L ipxserver.log
```

In DOSBox (with `ipx=true` in the `[ipx]` section of its configuration) connect
with `IPXNET CONNECT <address of the server> 2130`. Without the port number
DOSBox uses 213. DOSBox itself only connects via IPv4; the IPv6 socket of the
server is of use for clients which can do IPv6.

**Packet size.** IPv4 clients may send and receive IPX packets of up to 1452
bytes. For IPv6 clients the limit is 1232 bytes, so that no packet ever needs
IPv6 fragmentation: 1232 bytes plus the IPv6 and UDP headers fit the minimum
MTU of 1280 bytes which every IPv6 path has to support. IPv6 routers do not
fragment; bigger packets would depend on "packet too big" messages and IPv6
fragments getting through, which many firewalls block. So a packet from an IPv6
client bigger than 1232 bytes is dropped as "packet too long", and a packet from
an IPv4 client bigger than 1232 bytes is not forwarded to IPv6 clients. The
latter is logged once per client and counted in the data rates (SIGUSR1, idle
removal). Most IPX games send far smaller packets.

**Logging.** Connects, disconnects and important events are always appended to
the log file. In addition, messages are sent to syslog, filtered by `-v`/`-q`.
On systems without syslog (Windows, containers) and with `-n` these messages
go to the terminal (stderr) instead.

**Slow rounds.** The server works in rounds: wait for packets, then handle
signals, clean up, process the federation and forward the packets. While a
round runs, no packet is forwarded, so a slow round means lag for all players,
the partners' included. Normally a round takes well below a millisecond. A
round of 100 ms or more is logged as a warning with the time of each part,
e.g. *Slow main loop round: 251 ms (signals 0 ms, cleanup 0 ms, federation
0 ms, 1 packet(s) 250 ms; logging took 250 ms of it)*. The logging time is
listed separately, as writing to the log is the only part which may have to
wait for something outside the program (disk, syslog, terminal). There is at
most one such warning every 10 seconds; further slow rounds are counted and
summarised. If players notice lag and none of the servers involved logged a
slow round, the servers were not the cause.

**Exit codes.** 0 = regular end, 1 = a socket could not be opened, 2 = faulty
command line, 4 = log file could not be opened, 5 = log file could not be
written, 6 = partner file could not be read or is faulty, 99 = unexpected
internal error.

**Node addresses.** Every client gets an IPX node address of 6 bytes: the
server's node prefix (4 bytes) and a counter (2 bytes). The log shows them as
`prefix:counter`, e.g. `02000000:0007`. Without federation the prefix is the
fixed `02000000`. For the clients this makes no difference: DOSBox and
IPXWrapper take whatever node the server assigns, send everything to the
server and never use the node as an address. Only DOSBox's `IPXNET PING`
prints nodes as if they were IP address and port, so it shows made-up
addresses there. The counter skips nodes in use; a node which just became free
is handed out again only after 65536 further registrations. Other clients
cannot read anybody's IP address from a node.

### Windows

1. Unpack `ipxserver.exe`, e.g. to `C:\Program Files\ipxserver`.
2. Allow the incoming UDP ports in the firewall (administrator terminal):

   ```
   netsh advfirewall firewall add rule name="ipxserver" dir=in action=allow protocol=UDP localport=213
   ```

   For a federation, allow the TCP federation port, too:

   ```
   netsh advfirewall firewall add rule name="ipxserver federation" dir=in action=allow protocol=TCP localport=213
   ```

3. Start it: `ipxserver.exe -n`. Windows has no restriction on ports below
   1024, so port 213 just works.

`Ctrl+C` stops the server, `Ctrl+Break` lists the connected clients. The
default log file is in `%ProgramData%\ipxserver`; if the account running the
server may not write there, choose another place with `--logfile`.

To start the server automatically with the system, one way is a scheduled
task (administrator terminal):

```
schtasks /Create /TN ipxserver /SC ONSTART /RU SYSTEM /TR "\"C:\Program Files\ipxserver\ipxserver.exe\""
```

### Linux

For a manual start, unpack the archive and run `./ipxserver -n -p 2130`. For
permanent operation use the included systemd unit, which also solves the port
question (next section):

```
sudo install -m 755 ipxserver /usr/local/bin/ipxserver
sudo install -m 644 ipxserver.service /etc/systemd/system/ipxserver.service
sudo systemctl daemon-reload
sudo systemctl enable --now ipxserver
```

```
systemctl status ipxserver                 # is it running?
journalctl -u ipxserver -f                 # the syslog messages
sudo tail -f /var/log/ipxserver/ipxserver.log
sudo systemctl kill -s USR1 ipxserver      # list the connected clients in the journal
sudo systemctl kill -s HUP ipxserver       # disconnect all clients
sudo systemctl stop ipxserver
```

Options are added to the `ExecStart=` line of the unit. If a firewall is
active, open the UDP port(s), e.g. `sudo ufw allow 213/udp`, and for a
federation the TCP federation port as well, e.g. `sudo ufw allow 213/tcp`.

Without systemd the signals are sent with `pkill -USR1 ipxserver`,
`pkill -HUP ipxserver` and `pkill ipxserver`. They take effect within one
second.

## Federation of several servers

A single server for everybody means long ways for those far away. Several
independent servers split the players: clients of one server cannot see those
of another. A federation combines the advantages. Each server serves the
clients near it, and the servers pass packets between their clients, so that
everybody sees everybody, as if they were all on one server. The clients notice
nothing of this, except perhaps in the ping times. Nothing has to be changed on
the clients.

### Rules and requirements

* **Every server is solely responsible for its own clients.** It registers
  them, removes them after the idle time (`-i`), and tells its partners only
  about these changes: new client, client removed, or the complete list after
  a (re)connect. The partners keep a mirror list, so they know which clients
  the other side has. They never time out foreign clients themselves.
* **No routing.** Between two clients there are at most two servers, their
  home servers. What a server receives from a partner, it delivers to its own
  clients only, never to another partner. Loops are therefore impossible.
* **Full mesh.** Clients only see clients of servers which are directly paired
  with their own. With the pairs A–B and B–C but not A–C, clients of A and C
  do not see each other (while clients of B see everybody). So every server
  should be paired with every other one.
* **Reachable from outside.** Every server must be reachable from outside on
  its UDP port and on its TCP federation port (port forwarding, firewall).
  Techniques to get through NAT without port forwarding (hole punching) are
  not supported.
* **Mutual consent.** Two servers only cooperate if both list each other in
  their partner files, with the same pair secret. Nobody can join a server to
  someone else's federation just by connecting to it.

### Setting up a pair

The example pairs `ipx-eu.example.org` and `ipx-us.example.org`.

1. One of the two operators creates a pair secret and passes it to the other
   one (on a confidential way):

   ```
   ipxserver --generate-secret
   ```

   The secret is printed on the console only; the server never writes it
   anywhere. Each pair of servers gets a secret of its own.

2. Both create a partner file, one line per partner: server ID, host (name or
   IP address), TCP federation port, pair secret. `#` starts a comment.

   On `ipx-eu`:

   ```
   # server-id           host                 port  pair secret
   ipx-us.example.org    ipx-us.example.org   213   3f1c9a2e-7b44-4d0e-9c61-5a8e2f0d7b13  # US server, operator Bob
   ```

   On `ipx-us` the same with `ipx-eu.example.org`. The server ID in the file
   must be exactly what the partner gives as `--server-id`. Any short name
   without spaces works; the host name is a good choice.

3. Both start their server with ID and partner file:

   ```
   ipxserver --server-id ipx-eu.example.org --peers /etc/ipxserver/peers.conf
   ```

4. Both open the TCP federation port (by default the same number as the UDP
   port, `--fed-port` sets another one) in the firewall and, if needed, the
   port forwarding.

The log shows the result: `[peer ipx-us.example.org] connected …`, then
`UDP path established, game traffic flows`.

**Protecting the partner file.** It contains the secrets. The server only reads
it. On Windows restrict it to the administrators and the account of the
service. The systemd unit runs the service as a throw-away user
(`DynamicUser=yes`), so "only root may read it" would lock out the service
itself. Hand it over as a credential instead; systemd makes it readable for the
service only:

```
LoadCredential=peers:/etc/ipxserver/peers.conf
ExecStart=/usr/local/bin/ipxserver --server-id ipx-eu.example.org --peers=%d/peers
```

`%d` is the directory systemd puts the credentials in. The included unit file
has these lines as a comment. Changes to the partner file take effect at the
next start of the server.

### Who is accepted as partner

An incoming connection has to pass two checks:

1. **Pre-filter.** The server ID it claims must be in the partner file, and the
   connection must come from that partner's address. For an IP address in the
   file the address must match. For a host name, the name is resolved (A and
   AAAA records), and the address must be one of the results; on a mismatch
   the name is resolved once more, in case a dynamic address just changed.
   Reverse DNS is not used: anyone can make the reverse entry of their own IP
   address say any name. A connection failing this check is closed without a
   word, so that strangers cannot find out which IDs exist.
2. **Handshake.** Both servers prove that they know the pair secret, without
   ever sending it. Each sends a random number, the other one answers with a
   cryptographic checksum (HMAC-SHA256) over secret, both random numbers, both
   server IDs and its role. Only if both answers are right does the connection
   count. The pre-filter alone would not be enough: an address can change
   hands, a DNS entry can be hijacked.

The UDP side of the link is protected separately, see below.

### Node addresses in a federation

The node prefix (first 4 bytes of every client node) tells which server a
client belongs to, so it must be unique in the federation. It is derived from
the server ID; with about 2.1 billion possible values a collision is
practically ruled out (about 0.0002 % with 100 servers). Should two partners
end up with the same prefix anyway, the link is refused with
`node prefix … is used by both servers` in the log. As the same server ID
always gives the same prefix, the conflict stays until one of the two
operators sets another prefix with `--node-prefix` (8 hex digits, the first
byte even and not `00`, e.g. `4a02c3f1`).

A client which moves to another server of the federation simply gets a node
with that server's prefix there. Its old entry runs out on the old server
after the idle time. Nodes of different servers can never collide.

### Limits per partner

Two limits protect the own clients from a faulty or malicious partner. Both
apply per partner; `0` switches a limit off.

* **`--peer-max-nodes`** (default 4096): the most clients a partner may
  announce. Announcements beyond the limit are ignored, which is logged once
  per link. The partner's surplus clients are invisible to the own clients:
  they cannot see their games, and packets from them are dropped.
* **`--peer-max-rate`** (default 2000): the most packets per second accepted
  from a partner, counted over all of its clients (a broadcast counts once).
  Short peaks up to the amount of one second are allowed; everything above is
  dropped. The number of dropped packets is logged at most once a minute per
  link.

What changing them means:

* **Too low:** game traffic of the partner's clients is lost. In the game this
  shows as stuttering, lag or dropped connections, for the players on the
  other server only. Look for `more than … packets/s` or `announces more than
  … clients` in the log.
* **Too high or `0`:** a partner which runs amok, or whose operator means
  harm, can flood your clients and your upload bandwidth.
* **Estimate:** with k clients on the partner's side, m on yours and r packets
  per second each player sends to each other one, the partner sends about
  k × m × r packets per second. Four plus four players with 35 packets per
  second make 560. The default leaves plenty of room for that; raise it for
  big events with many players on both sides.

### Packet size on IPv6 links

Over IPv6 no packet ever needs IP fragmentation: IPv6 routers do not fragment,
and many firewalls drop fragments or the messages a sender needs to fragment
on its own. Every UDP packet between two servers connected via IPv6 is
therefore at most 1232 bytes (the IPv6 minimum MTU of 1280 bytes minus the
headers). Bigger IPX packets (up to 1452 bytes from IPv4 clients) are split by
the sending server into two parts and put together again by the receiving
server. Over IPv4 links packets are sent as they are. (For IPv6 clients the
same limit applies, see "Packet size" under
[Running the server](#running-the-server).)

### What happens when

| Situation | Behaviour |
| --- | --- |
| Server starts | It connects to all partners. If both dial each other at the same time, the connection opened by the server with the smaller server ID stays (on both sides alike). |
| Partner not reachable | Retries after 5 s, then doubling up to 5 minutes, with some random spread. The first failure is logged, the retries only go to the syslog. |
| Connection breaks down without notice (network down, partner frozen) | Detected after at most 15 s without any message (heartbeats every 5 s). The partner's clients disappear from the own clients' view, both sides retry as above, and after the reconnect each sends its complete client list. |
| Partner shuts down regularly | It says goodbye (BYE). The link ends at once; no retries, the partner connects again when it is back. |
| Partner restarts or changes its address | Its new connection replaces the old one right away. |
| UDP path broken while TCP still works | Each server sends probes over UDP (every second until the partner confirmed, then every 30 s). After 90 s without a valid probe the partner is told, and it probes every second again. |
| All links break down within 15 s | Logged as a hint that the server's own network connection may be the problem. |

The own clients keep their registration and their node throughout. Only the
view on the partner's clients is interrupted, typically for about 15 seconds
plus the time to reconnect.

### Security

* Only servers which know the pair secret take part (see above).
* Probes, which tell a server where to send UDP packets to its partner, carry a
  checksum with a key that is new for every connection, and a counter against
  replaying them.
* A partner may only announce clients with its own prefix, and packets are
  only accepted from the partner's UDP end point and from clients it
  announced.
* Not protected: the traffic is not encrypted (game traffic as well as the
  control messages). Somebody sitting on the line between two servers could
  read it or take over a connection, and somebody who can forge UDP sender
  addresses could inject packets in the name of a partner's clients. That is
  the same level of protection as between clients and server.
* Every operator of a partner server sees all broadcasts of the federation and
  all packets to its own clients. Whoever puts a server into the partner file
  trusts its operator.

The cryptography (SHA-256, HMAC-SHA256) is implemented in the server itself,
and the random numbers come from `Guid.NewGuid()`. This keeps the program free
of a dependency on OpenSSL, which .NET would otherwise load on Linux. See
`Federation/Crypto.cs` for the reasoning.

### How it works inside

For developers; the details are in the comments of the files in
`src/ipxserver/Federation/` and in `Server.Federation.cs`.

* **Threads.** The main loop stays the only owner of all tables and never
  blocks; all game traffic and the probes go through its UDP sockets. Each
  partner has a thread of its own for the TCP connection, so a hanging partner
  can only stall its own thread. An accept thread takes incoming connections
  and runs every handshake in a short-lived thread. The threads only exchange
  messages: partner threads queue events for the main loop and wake it up
  through a loopback UDP socket in its `Select()` list; the main loop queues
  commands for the partner threads.
* **TCP control connection**, one per pair: handshake, then `LINK_PARAMS`
  (node prefix, probe ID, UDP ports), `FULL_SYNC`, `REG`, `UNREG`,
  `UDP_LEARNED`, `UDP_LOST`, `HEARTBEAT`, `BYE`, `ERROR`. Frames: 2 bytes
  length, 1 byte type, payload.
* **UDP.** Relay packets are the clients' IPX packets, unchanged. A server
  learns its partner's UDP end point from the partner's probes, from the
  address they actually arrive from, so that NAT routers rewriting ports do not
  matter. Probes and fragments look like IPX packets with the network number
  `IPXR`, which clients never use; they are recognised before any client
  checks.

## Port 213 on Linux without running as root

On Linux only root may open ports below 1024. The standard port 213 is one of
them. There are several ways to use it without the server running as root
permanently. They are listed in the order of recommendation. Everything here
applies to the TCP federation port as well, which by default has the same
number; the server opens it together with the UDP ports, before it drops its
privileges.

### 1. systemd grants the one needed privilege (recommended)

This is what `contrib/ipxserver.service` does. systemd starts the server as an
unprivileged user from the first moment and hands it exactly one capability,
`CAP_NET_BIND_SERVICE`:

```
DynamicUser=yes
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
```

The server is never root, not even during start-up.

### 2. Start as root, the server drops the privileges itself

This is the method of the Perl version, and it works in C# as well: .NET has
no API of its own for this, but the server calls the functions of the C
library directly (`setgroups`, `setgid`, `setuid`). When started as root, it
opens the log file and the sockets, then switches to the user given with `-u`
(default `nobody`) for good, and logs that it did so:

```
sudo ./ipxserver -u nobody
```

Unlike the Perl version it also leaves the group `root`. If switching fails
(e.g. the user does not exist), the server continues as root and writes a
warning to the logs, as the Perl version did.

### 3. Give the capability to the executable file

```
sudo setcap cap_net_bind_service=+ep /usr/local/bin/ipxserver
```

From then on every user may start this file with a port below 1024. This must
be repeated after every update of the file. It works with the single-file
binary only, not when starting via `dotnet ipxserver.dll`. As the user is not
root, the default log file in `/var/log` is not writable; pass `--logfile`.

### 4. Lower the limit for privileged ports

```
sudo sysctl -w net.ipv4.ip_unprivileged_port_start=213
```

(permanent: put `net.ipv4.ip_unprivileged_port_start=213` into a file in
`/etc/sysctl.d/`). Despite the name the setting covers IPv6 as well. It allows
all users to use all ports from 213 on.

### 5. Listen on a high port and redirect

Run the server on an unprivileged port and let the packet filter redirect:

```
./ipxserver -p 2130 --logfile ~/ipxserver.log
sudo iptables  -t nat -A PREROUTING -p udp --dport 213 -j REDIRECT --to-ports 2130
sudo ip6tables -t nat -A PREROUTING -p udp --dport 213 -j REDIRECT --to-ports 2130
```

Or simply tell the clients the high port: `IPXNET CONNECT server 2130`.

## Differences to the Perl version

Functional changes requested for the port:

* Non-blocking main loop with a timeout of one second, see the top of this
  document. The cleanup (idle clients, expired penalties) runs in every round
  of the loop: a client is removed as soon as its idle time is over, and a
  penalty ends exactly ten minutes after it was imposed (`PenaltyDuration`).
  The Perl version ran the cleanup every ten minutes, and only when a packet
  arrived. Signals are processed in the main loop, at most one second after
  they arrive.
* IPv6 support with the new options `-P`/`--port6`, `-4` and `-6`. If the
  system has no IPv6 at all, the server logs a warning and serves IPv4 only.
* IPX node addresses consist of the server's node prefix and a counter
  (`02000000:0007`) instead of IP address and port (`192.168.0.2:58619` →
  `c0a80002e4fb`), for IPv4 and IPv6 clients alike, see "Node addresses"
  under [Running the server](#running-the-server). In the logs IPv6 clients
  appear as `[address]:port`.
* Federation of several servers (options `--server-id`, `--peers` and
  others), see [Federation of several servers](#federation-of-several-servers).

Changes caused by the platform:

* No fork into the background; a .NET process cannot do that. Use systemd (or
  the task scheduler on Windows). `-n` only means "also log to the terminal".
  Exit code 3 (fork failure) no longer occurs.
* New option `-L`/`--logfile`, because the fixed path `/var/log/ipxserver.log`
  exists neither on Windows nor is it writable for a non-root user.
* Syslog messages are sent to the socket `/dev/log` directly. If it does not
  exist, they go to stderr.
* The default port is the constant 213; `/etc/services` is not consulted.
* Signals on Windows: `Ctrl+C`, closing the console and system shutdown end
  the server; `Ctrl+Break` lists the clients. There is no equivalent of
  SIGHUP (disconnect all clients) on Windows.
* The version number is a normal `major.minor.patch` (starting with 2.0.0)
  instead of a date.

Small corrections:

* Lifting a penalty deleted the wrong hash key in Perl (`$ignore{$_}` instead
  of `$ignore{$reinstated_ip}`), so penalties were never lifted. Fixed.
* When dropping privileges the group is changed, too (was commented out).
* Instead of the periodic message "Cleanup time … exceeded" of the Perl
  version, the server logs one summary line at level INFO ("Cleanup done: …")
  whenever the cleanup removed a client or lifted a penalty, and nothing
  otherwise.
* The start messages are written to the log file with `-n` as well, and two
  lines were added (listening ports, dropped privileges).
* Packets longer than the limit (1452 bytes, via IPv6 1232 bytes) are logged
  as "packet too long" together with their size (Perl cut them off and then
  complained about the length field).
* An idle timeout of 0 or less is rejected.
* Flags may be bundled (`-vvv`).

Unchanged on purpose: the penalty list only throttles log messages, it does
not block hosts; an offending host can still register properly afterwards.

## Licence

GNU General Public License, version 2 or later, like the Perl original.
Copyright (C) 2010 Alexander Clouter.
