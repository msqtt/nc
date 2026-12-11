# nc

A single-file **netcat** built on the Python standard library only.

It connects to (or listens on) a TCP or UDP port and pipes bytes between the socket and stdin/stdout,
including the parts that matter in practice: half-close on stdin EOF, idle timeouts, a keep-listening
mode, UDP, and a port scanner.

- One script, `nc.py`, no third-party dependencies
- Compatible with **Python 2.7.5+** and **Python 3.x**
- No root or special privileges needed
- IPv4 and IPv6 (IPv4 results are tried first)
- Also served at `https://nc.msqt.fun`, so `curl -sSL nc.msqt.fun | python3 - example.com 80` runs it without installing anything

## Requirements

Nothing but a Python interpreter. No raw sockets, no capabilities, no `sudo`.

```bash
python3 nc.py example.com 80        # Python 3.x
python2 nc.py example.com 80        # Python 2.7.5+
./nc.py example.com 80              # needs "python" on PATH (the shebang)
```

Modern systems usually ship only `python3`, so name the interpreter explicitly.

Compatibility note: the script was tested on **Python 2.7.18** and **Python 3.15**. It only uses syntax and
standard-library APIs that already existed in 2.7.5, so every version from 2.7.5 up works. The data plane
goes through `os.read` / `os.write` on file descriptors 0 and 1, never through `sys.stdin` / `sys.stdout`,
so payloads stay byte-exact on both interpreters.

## Quick start

```bash
# connect and relay stdin <-> socket
python3 nc.py example.com 80

# one-shot HTTP request
printf 'GET / HTTP/1.0\r\n\r\n' | python3 nc.py -w 3 example.com 80

# listen for one connection
python3 nc.py -l -p 9000

# keep listening after a client disconnects
python3 nc.py -l -k -p 9000

# UDP
python3 nc.py -u 127.0.0.1 9000

# port scan
python3 nc.py -z -v example.com 80,443,8000-8010
```

Sample scan output (`-z -v`):

```
80
nc: Connection to example.com port 80 (tcp) succeeded!
nc: connect to example.com port 443 (tcp) failed: Connection refused
nc: 1 of 2 ports open
```

Open ports go to stdout, one per line, so `-z` composes with other tools:

```bash
python3 nc.py -z -w 1 192.168.1.1 22,80,443 | while read -r port; do echo "open: $port"; done
```

## Command-line options

| Option | Description | Default |
| --- | --- | --- |
| `host [port]` | target host and port, or bind address and port with `-l` | required |
| `-l, --listen` | listen for a connection instead of connecting | off |
| `-k, --keep-open` | with `-l`, keep listening after a client disconnects | off |
| `-p, --port PORT` | port, or a port list such as `80,443,8000-8010` with `-z` | the positional port |
| `-u, --udp` | use UDP instead of TCP | TCP |
| `-z, --zero-io` | scan ports without transferring any data | off |
| `-n, --no-dns` | do not resolve host names, require IP addresses | off |
| `-w, --timeout SEC` | connect timeout and idle timeout in seconds | no timeout, 3.0 for `-z` |
| `-v, --verbose` | print progress and diagnostics on stderr | off |
| `-q, --quiet` | do not warn about non-fatal problems | off |
| `-V, --version` | print the version | |

The port can be given positionally or with `-p`, but not both. With `-l` a single positional argument is
the port; with `-l` plus `-p`, the positional argument is the bind address. `-z` needs a host and a port
expression (`80`, `80,443` or `8000-8010`).

## Behaviour worth knowing

- **stdin EOF does not end the session.** The write side is half-closed (`shutdown(SHUT_WR)`) and the
  socket keeps streaming to stdout until the peer closes. Without `-q` a one-line notice goes to stderr:
  `nc: stdin is at EOF, relaying socket -> stdout only`.
- **`-w` is both a connect timeout and an idle timeout.** Without it the connection blocks until the
  operating system gives up, and an idle session never times out.
- **stdout closing is not an error.** Piping into `head` ends the session quietly.
- **UDP client**: stdin EOF arms an idle timer (`-w`, or 5 seconds by default) so the client does not
  hang forever waiting for datagrams that never arrive.
- **UDP listener**: it replies to the last peer it heard from, and stops after `-w` (or 5 seconds) of
  silence once stdin is at EOF.
- **`-z` exit code**: 0 when at least one port is open, 1 when none is.

## Running it straight from a URL

The script is a single file, so it can be piped into the interpreter. It is served at `https://nc.msqt.fun`:

```bash
curl -sSL nc.msqt.fun | python3 - example.com 80      # stdin is the script
python3 <(curl -sSL nc.msqt.fun) example.com 80       # stdin stays the terminal
```

The first form hands the script to `python` on stdin, so stdin is already at EOF by the time the relay
starts: the session is socket -> stdout only, which is exactly what you want for `GET`-style requests and
banner grabs. The second form keeps stdin on the terminal, so typing works in both directions.

## How it works

1. `socket.getaddrinfo(AF_UNSPEC, ...)` resolves the host (`AI_PASSIVE` when listening, `AI_NUMERICHOST`
   with `-n`); every returned address is tried in turn, IPv4 first, so an IPv6-only host still works.
2. Connecting uses a socket timeout rather than a non-blocking `connect_ex` plus `select`, which keeps
   the timeout honest on stacks that never report a connecting socket as writable.
3. One `select` loop watches the socket and fd 0. Socket data is written to fd 1 with `os.write`
   (short writes, `EINTR` and `EAGAIN` handled, `EPIPE` ends the session); stdin data is written to the
   socket. A `-w` deadline is reset on every byte moved in either direction.
4. All diagnostics go to stderr with a `nc: ` prefix; stdout carries payload only, so `-z` output and
   relayed bytes can be piped safely.

## Limitations

- No `-e` / `-c`: the tool never executes a program, on purpose
- No TLS
- No Unix domain sockets
- `-z` scans sequentially in ascending port order; it is not a fast parallel scanner
- UDP is connectionless: the listener can only reply to the last peer it heard from

## Exit codes

| Exit code | Meaning |
| --- | --- |
| 0 | finished normally (`-z`: at least one port was open) |
| 1 | runtime error: unresolvable host, connect/bind failure, or `-z` found no open port |
| 2 | invalid command line (argparse prints the usage) |
| 130 | interrupted with `Ctrl-C` |

## License

MIT
