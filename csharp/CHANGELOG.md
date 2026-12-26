# Changelog

All notable changes to the C# port of ipxserver. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); version numbers
follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- Federation of several servers: clients of all servers see each other, as if
  they were on one server. New options `--server-id`, `--peers` (partner
  file), `--fed-port`, `--node-prefix`, `--peer-max-nodes`, `--peer-max-rate`
  and `--generate-secret`; see the README section "Federation of several
  servers". Partners authenticate each other with a pair secret
  (HMAC-SHA256 challenge-response), exchange their client lists over a TCP
  control connection and relay the game traffic over UDP. No dependency on
  OpenSSL: SHA-256 and HMAC are part of the program.
- Exit code 6: the partner file could not be read or is faulty.
- Diagnostics: a round of the main loop taking 100 ms or more is logged as a
  warning ("Slow main loop round: …") with the time of signals, cleanup,
  federation, packet handling and logging. At most one warning every
  10 seconds, further slow rounds are summarised.

- Size limit for IPv6 clients: they may send and receive IPX packets of at most
  1232 bytes (IPv6 minimum MTU of 1280 bytes minus the headers), so that IPv6
  fragmentation never occurs. Bigger packets from IPv6 clients are dropped;
  bigger packets from IPv4 clients are not forwarded to IPv6 clients, which is
  logged once per client and counted in the data rates. IPv4 keeps its limit of
  1452 bytes.

### Changed

- IPX node addresses consist of the server's node prefix (4 bytes) and a
  counter (2 bytes), e.g. `02000000:0007` in the log, instead of IP address
  and port (IPv4) or `fd` plus a hash (IPv6). Clients cannot read each other's
  IP addresses from the nodes any more. For DOSBox and IPXWrapper this is
  transparent; only DOSBox's `IPXNET PING` shows made-up addresses.
- The start-up lines in the log file include the node prefix.

- The message for oversized packets includes the size and the limit, e.g.
  "packet too long (1453 > 1452 bytes)".

- The cleanup of idle clients and expired penalties runs in every round of the
  main loop (at least once per second) instead of once per ten minutes. A
  client is removed as soon as its idle time is over; a penalty ends exactly
  ten minutes after it was imposed. Before, both could happen up to ten
  minutes late.
- The message "Cleanup time … exceeded. Cleaning up..." was removed. With the
  cleanup running every second it would have filled the syslog at level INFO.
  Instead, one summary line "Cleanup done: N client(s) removed, M
  penalty/penalties lifted." is logged at level INFO, and only when the
  cleanup actually did something.
- The constant `Server.CleanupInterval` was renamed to `PenaltyDuration`, as it
  now only sets the length of a penalty (600 s).
- The start-up line in the log file reads "Penalty duration: 600 s, …" instead
  of "Clean up interval: 600 s, …".
- The penalty messages read "Ignoring … for 600 seconds" instead of
  "Ignoring … for at least 600 seconds".

## [2.0.0] - 2026-11-17

### Added

- First release of the C# port of `perl/ipxserver.pl`, running on Windows and
  Linux from the same source and shipped as a single self-contained
  executable.
- Non-blocking main loop with a timeout of one second, so housekeeping and
  signals are handled without incoming traffic.
- IPv6 support with the options `-P`/`--port6`, `-4` and `-6`.
- Option `-L`/`--logfile`.

See the README section "Differences to the Perl version" for all deviations
from the Perl script.
