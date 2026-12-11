#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""netcat in a single Python file, standard library only.

Connects to (or listens on) a TCP or UDP port and pipes bytes between the
socket and stdin/stdout, like nc(1).  Runs on Python 2.7.5+ and Python 3.x.

    python3 nc.py example.com 80           # connect and relay
    printf 'GET / HTTP/1.0\\r\\n\\r\\n' | python3 nc.py -w 3 example.com 80
    python3 nc.py -l -p 9000               # listen for one connection
    python3 nc.py -l -k -p 9000            # keep listening
    python3 nc.py -u 127.0.0.1 9000        # UDP
    python3 nc.py -z example.com 80,443    # port scan

There is no -e/-c (run a program) and no TLS: this is a plain byte pipe.
"""

from __future__ import print_function

import argparse
import errno
import os
import select
import socket
import sys
import time

VERSION = '1.0.0'
PROG = 'nc'
CHUNK = 65536
STDIN_FD = 0
STDOUT_FD = 1
SCAN_TIMEOUT = 3.0
UDP_IDLE_DEFAULT = 5.0


class FatalError(Exception):
    """Raised for errors that should end the program with a message."""


class OutputClosed(Exception):
    """Raised when stdout goes away (EPIPE), e.g. when piped into head."""


def warn(message):
    sys.stderr.write('%s: %s\n' % (PROG, message))


def describe(exc):
    """Readable text for a socket.error or OSError."""
    text = getattr(exc, 'strerror', None)
    return text if text else str(exc)


def select_wait(rlist, wlist, timeout):
    """select.select that survives EINTR."""
    while True:
        try:
            return select.select(rlist, wlist, [], timeout)
        except (select.error, OSError) as exc:
            if getattr(exc, 'errno', None) != errno.EINTR:
                raise


def write_all(fd, data):
    """Write every byte of data to fd, retrying short writes and EAGAIN."""
    while data:
        try:
            written = os.write(fd, data)
        except OSError as exc:
            if exc.errno == errno.EINTR:
                continue
            if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                select_wait([], [fd], 0.2)
                continue
            if exc.errno == errno.EPIPE:
                raise OutputClosed()
            raise
        data = data[written:]


def out(data):
    """Write payload bytes to stdout."""
    write_all(STDOUT_FD, data)


def parse_ports(spec):
    """Turn '80,443,8000-8010' into a sorted list of unique port numbers."""
    ports = set()
    for part in spec.split(','):
        part = part.strip()
        if not part:
            raise FatalError('empty port in "%s"' % spec)
        if '-' in part:
            low_text, _, high_text = part.partition('-')
            low_text, high_text = low_text.strip(), high_text.strip()
            if not low_text or not high_text:
                raise FatalError('bad port range "%s"' % part)
            try:
                low, high = int(low_text), int(high_text)
            except ValueError:
                raise FatalError('bad port range "%s"' % part)
            if low > high:
                raise FatalError('bad port range "%s": %d > %d' % (part, low, high))
            if low < 1 or high > 65535:
                raise FatalError('port range "%s" is outside 1-65535' % part)
            ports.update(range(low, high + 1))
        else:
            try:
                port = int(part)
            except ValueError:
                raise FatalError('bad port "%s"' % part)
            if port < 1 or port > 65535:
                raise FatalError('port %d is outside 1-65535' % port)
            ports.add(port)
    if not ports:
        raise FatalError('no ports in "%s"' % spec)
    return sorted(ports)


def parse_single_port(text):
    """Parse one port number; lists and ranges need -z."""
    try:
        port = int(text)
    except ValueError:
        raise FatalError('bad port "%s" (use -z for lists and ranges)' % text)
    if port < 1 or port > 65535:
        raise FatalError('port %d is outside 1-65535' % port)
    return port


def resolve(host, port, socktype, passive=False, numeric=False):
    """getaddrinfo with the flags this tool needs, IPv4 results first."""
    flags = 0
    if passive:
        flags |= socket.AI_PASSIVE
    if numeric:
        flags |= socket.AI_NUMERICHOST
    try:
        infos = socket.getaddrinfo(host, port, socket.AF_UNSPEC, socktype, 0, flags)
    except socket.gaierror as exc:
        raise FatalError('cannot resolve %s: %s' % (host or '*', describe(exc)))
    if not infos:
        raise FatalError('cannot resolve %s' % (host or '*'))
    v4 = [info for info in infos if info[0] == socket.AF_INET]
    return v4 + [info for info in infos if info[0] != socket.AF_INET]


def with_port(sockaddr, port):
    """Same address with another port; IPv6 sockaddrs carry extra fields."""
    return (sockaddr[0], port) + tuple(sockaddr[2:])


def connect_with_timeout(family, socktype, sockaddr, timeout):
    """Connect and return a blocking socket; raises socket.error on failure.

    A timeout of None blocks until the operating system gives up.  socket.timeout
    is a socket.error on both Python 2.7 and 3.x, so callers only need to catch
    socket.error.
    """
    sock = socket.socket(family, socktype)
    try:
        sock.settimeout(timeout)
        sock.connect(sockaddr)
        sock.settimeout(None)
        return sock
    except Exception:
        sock.close()
        raise


def listen_socket(family, socktype, sockaddr):
    """Bind and (for TCP) listen; raises socket.error on failure."""
    sock = socket.socket(family, socktype)
    try:
        if hasattr(socket, 'SO_REUSEADDR'):
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(sockaddr)
        if socktype == socket.SOCK_STREAM:
            sock.listen(1)
        return sock
    except Exception:
        sock.close()
        raise


class Relay(object):
    """Pipes bytes between a connected socket and stdin/stdout."""

    def __init__(self, sock, in_fd=STDIN_FD, out_fd=STDOUT_FD, idle=None,
                 verbose=False, quiet=False, udp=False):
        self.sock = sock
        self.in_fd = in_fd
        self.out_fd = out_fd
        self.idle = idle
        self.verbose = verbose
        self.quiet = quiet
        self.udp = udp

    def run(self):
        """Relay until the peer closes, both sides finish, or idle expires."""
        watch = [self.sock, self.in_fd]
        idle = self.idle
        deadline = None if idle is None else time.time() + idle
        while watch:
            timeout = None
            if deadline is not None:
                timeout = deadline - time.time()
                if timeout <= 0:
                    if self.verbose:
                        warn('idle timeout')
                    return
            readable, _, _ = select_wait(watch, [], timeout)
            if not readable:
                continue

            moved = False
            if self.sock in readable:
                if not self._from_socket():
                    return
                moved = True
            if self.in_fd in readable:
                data = self._read_stdin()
                if data is None:
                    watch.remove(self.in_fd)
                    self._stdin_closed()
                    if self.udp and idle is None:
                        idle = UDP_IDLE_DEFAULT
                        if not self.quiet:
                            warn('stdin is at EOF, stopping after %g seconds '
                                 'of silence' % idle)
                        deadline = time.time() + idle
                    continue
                if data:
                    if not self._to_socket(data):
                        return
                    moved = True
            if moved and idle is not None:
                deadline = time.time() + idle

    def _from_socket(self):
        """Copy socket -> stdout; False means the relay must stop."""
        try:
            data = self.sock.recv(CHUNK)
        except socket.error as exc:
            if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK, errno.EINTR):
                return True
            if not self.quiet:
                warn('receive failed: %s' % describe(exc))
            return False
        if not data:
            if self.udp:
                return True
            return False
        try:
            write_all(self.out_fd, data)
        except OutputClosed:
            return False
        return True

    def _read_stdin(self):
        """Bytes from stdin, None at EOF or on a read error."""
        try:
            data = os.read(self.in_fd, CHUNK)
        except OSError as exc:
            if exc.errno == errno.EINTR:
                return b''
            return None
        return data if data else None

    def _to_socket(self, data):
        """Copy stdin -> socket; False means the relay must stop."""
        while data:
            try:
                sent = self.sock.send(data)
            except socket.error as exc:
                if exc.errno == errno.EINTR:
                    continue
                if not self.quiet:
                    warn('send failed: %s' % describe(exc))
                return False
            data = data[sent:]
        return True

    def _stdin_closed(self):
        if not self.udp:
            try:
                self.sock.shutdown(socket.SHUT_WR)
            except socket.error:
                pass
            if not self.quiet:
                warn('stdin is at EOF, relaying socket -> stdout only')


def run_connect(opt, host, port):
    """Connect to host:port and relay; raises FatalError when nothing works."""
    socktype = socket.SOCK_DGRAM if opt.udp else socket.SOCK_STREAM
    proto = 'udp' if opt.udp else 'tcp'
    infos = resolve(host, port, socktype, numeric=opt.no_dns)
    failure = None
    for family, stype, _, _, sockaddr in infos:
        try:
            sock = connect_with_timeout(family, stype, sockaddr, opt.timeout)
        except socket.error as exc:
            failure = exc
            continue
        if opt.verbose:
            warn('Connection to %s port %d (%s) succeeded!' % (host, port, proto))
        try:
            Relay(sock, idle=opt.timeout, verbose=opt.verbose,
                  quiet=opt.quiet, udp=opt.udp).run()
        finally:
            sock.close()
        return 0
    raise FatalError('connect to %s port %d (%s) failed: %s'
                     % (host, port, proto, describe(failure)))


def run_udp_server(opt, sock):
    """Serve UDP datagrams, remembering the last peer we heard from."""
    peer = None
    in_fd = STDIN_FD
    watch = [sock, in_fd]
    idle = opt.timeout
    deadline = None
    while watch:
        timeout = None
        if deadline is not None:
            timeout = deadline - time.time()
            if timeout <= 0:
                if opt.verbose:
                    warn('idle timeout')
                break
        readable, _, _ = select_wait(watch, [], timeout)
        if not readable:
            continue

        moved = False
        if sock in readable:
            try:
                data, addr = sock.recvfrom(CHUNK)
            except socket.error as exc:
                if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK, errno.EINTR):
                    continue
                if not opt.quiet:
                    warn('receive failed: %s' % describe(exc))
                break
            peer = addr
            try:
                write_all(STDOUT_FD, data)
            except OutputClosed:
                break
            moved = True
        if in_fd in readable:
            data = os.read(in_fd, CHUNK)
            if not data:
                watch.remove(in_fd)
                if idle is None:
                    idle = UDP_IDLE_DEFAULT
                    if not opt.quiet:
                        warn('stdin is at EOF, stopping after %g seconds of '
                             'silence' % idle)
                deadline = time.time() + idle
                continue
            if peer is None:
                if not opt.quiet:
                    warn('no peer has sent anything yet, dropping input')
            else:
                try:
                    sock.sendto(data, peer)
                    moved = True
                except socket.error as exc:
                    if not opt.quiet:
                        warn('send failed: %s' % describe(exc))
        if moved and idle is not None:
            deadline = time.time() + idle
    return 0


def run_listen(opt, host, port):
    """Bind, accept and relay; -k keeps accepting new connections."""
    socktype = socket.SOCK_DGRAM if opt.udp else socket.SOCK_STREAM
    proto = 'udp' if opt.udp else 'tcp'
    infos = resolve(host, port, socktype, passive=True, numeric=opt.no_dns)
    listener = None
    failure = None
    for family, stype, _, _, sockaddr in infos:
        try:
            listener = listen_socket(family, stype, sockaddr)
            break
        except socket.error as exc:
            failure = exc
    if listener is None:
        raise FatalError('cannot bind %s port %d (%s): %s'
                         % (host or '*', port, proto, describe(failure)))
    if opt.verbose:
        warn('listening on %s port %d (%s)' % (host or '*', port, proto))
    try:
        if opt.udp:
            return run_udp_server(opt, listener)
        while True:
            conn, peer = listener.accept()
            if opt.verbose:
                warn('connection from %s port %d' % (peer[0], peer[1]))
            try:
                Relay(conn, idle=opt.timeout, verbose=opt.verbose,
                      quiet=opt.quiet).run()
            finally:
                conn.close()
            if opt.verbose:
                warn('connection closed')
            if not opt.keep_open:
                return 0
    finally:
        listener.close()


def run_scan(opt, host, ports):
    """Report which ports accept a connection; 0 if any, 1 if none."""
    infos = resolve(host, 0, socket.SOCK_STREAM, numeric=opt.no_dns)
    family, socktype, _, _, sockaddr = infos[0]
    timeout = opt.timeout if opt.timeout is not None else SCAN_TIMEOUT
    found = 0
    for port in ports:
        try:
            sock = connect_with_timeout(family, socktype,
                                        with_port(sockaddr, port), timeout)
        except socket.error as exc:
            if opt.verbose:
                warn('connect to %s port %d (tcp) failed: %s'
                     % (host, port, describe(exc)))
            continue
        sock.close()
        found += 1
        out(b'%d\n' % port)
        if opt.verbose:
            warn('Connection to %s port %d (tcp) succeeded!' % (host, port))
    if opt.verbose:
        warn('%d of %d ports open' % (found, len(ports)))
    return 0 if found else 1


def split_positionals(parser, opt):
    """Work out (host, port text) from the positional arguments and -p."""
    args = list(opt.args)
    if len(args) > 2:
        parser.error('too many arguments: %s' % ' '.join(args))
    if len(args) == 2 and opt.port is not None:
        parser.error('port given twice: "%s" and -p %s' % (args[1], opt.port))
    if opt.listen:
        if len(args) == 2:
            return args[0], args[1]
        if len(args) == 1:
            if opt.port is None:
                return None, args[0]
            return args[0], opt.port
        if opt.port is None:
            parser.error('-l/--listen needs a port, e.g. -p 9000')
        return None, opt.port
    if len(args) == 2:
        return args[0], args[1]
    if len(args) == 1:
        if opt.port is None:
            parser.error('missing port for host %s' % args[0])
        return args[0], opt.port
    parser.error('missing host and port, e.g. example.com 80')


def build_parser():
    parser = argparse.ArgumentParser(
        prog='nc.py',
        description='netcat: connect to or listen on a TCP/UDP port and pipe '
                    'bytes between the socket and stdin/stdout '
                    '(standard library only).',
        epilog='examples:\n'
               '  python3 nc.py example.com 80\n'
               '  printf "GET / HTTP/1.0\\r\\n\\r\\n" | python3 nc.py -w 3 example.com 80\n'
               '  python3 nc.py -l -p 9000\n'
               '  python3 nc.py -l -k -p 9000\n'
               '  python3 nc.py -u 127.0.0.1 9000\n'
               '  python3 nc.py -z -v example.com 80,443,8000-8010\n'
               '  curl -sSL nc.msqt.fun | python3 - example.com 80\n'
               '  python3 <(curl -sSL nc.msqt.fun) example.com 80\n'
               'the first form gives up stdin (it is the script), the second keeps it\n'
               'python2 works too (2.7.5+); the shebang expects "python" on PATH.\n',
        formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('args', nargs='*', metavar='host [port]',
                        help='host and port to connect to, or bind address '
                             'and port with -l')
    parser.add_argument('-l', '--listen', action='store_true',
                        help='listen for a connection instead of connecting')
    parser.add_argument('-k', '--keep-open', action='store_true',
                        help='with -l, keep listening after a client disconnects')
    parser.add_argument('-p', '--port', metavar='PORT', default=None,
                        help='port, or a port list such as 80,443,8000-8010 '
                             'with -z (default: the positional port)')
    parser.add_argument('-u', '--udp', action='store_true',
                        help='use UDP instead of TCP')
    parser.add_argument('-z', '--zero-io', action='store_true',
                        help='scan ports without transferring any data')
    parser.add_argument('-n', '--no-dns', action='store_true',
                        help='do not resolve host names, require IP addresses')
    parser.add_argument('-w', '--timeout', type=float, default=None,
                        metavar='SEC',
                        help='connect timeout and idle timeout in seconds '
                             '(default: no timeout, %.1f for -z)' % SCAN_TIMEOUT)
    parser.add_argument('-v', '--verbose', action='store_true',
                        help='print progress and diagnostics on stderr')
    parser.add_argument('-q', '--quiet', action='store_true',
                        help='do not warn about non-fatal problems')
    parser.add_argument('-V', '--version', action='version',
                        version='nc %s' % VERSION)
    return parser


def main(argv=None):
    parser = build_parser()
    opt = parser.parse_args(argv)

    if opt.keep_open and not opt.listen:
        parser.error('-k/--keep-open only makes sense with -l/--listen')
    if opt.zero_io and opt.listen:
        parser.error('-z/--zero-io cannot be combined with -l/--listen')
    if opt.zero_io and opt.udp:
        parser.error('-z/--zero-io cannot be combined with -u/--udp')
    if opt.timeout is not None and opt.timeout <= 0:
        parser.error('-w/--timeout must be positive')

    host, port_text = split_positionals(parser, opt)

    try:
        if opt.zero_io:
            ports = parse_ports(port_text)
        else:
            ports = [parse_single_port(port_text)]
    except FatalError as exc:
        parser.error(str(exc))

    try:
        if opt.zero_io:
            return run_scan(opt, host, ports)
        if opt.listen:
            return run_listen(opt, host, ports[0])
        return run_connect(opt, host, ports[0])
    except FatalError as exc:
        warn(str(exc))
        return 1
    except KeyboardInterrupt:
        return 130


if __name__ == '__main__':
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
