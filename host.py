#!/usr/bin/env python3
"""
AetherNode host mode: the real relay, run on the user's own Windows PC.

relay.py listens on a Unix socket only, which Windows does not have. Here the
same RelayHandler, database and limits listen on 127.0.0.1 alone, and the
embedded Tor publishes that port as an onion service (see launcher.run_host).
Nothing else on the network can reach it: only Tor, on the same PC.

Sized for a personal computer, not a server: few connections at once, a small
SQLite cache, messages kept 7 days, smaller quotas, and no relay-to-relay
gossip. Honest difference with relay.py: a local TCP port can be reached by
any program on this PC, where a Unix socket can be restricted by file
permissions. Such a program only ever sees encrypted, signed payloads.
"""

import http.server
import os
import socket
import socketserver
import threading
from pathlib import Path

import ratelimit
import relay

LOOPBACK = "127.0.0.1"
HOST_MAX_CONNECTIONS = 16           # one thread each: the cap is the memory bound
HOST_IDLE_TIMEOUT_SECONDS = 30.0    # a silent connection must not hold a slot forever
HOST_MAX_TTL_SECONDS = 7 * 86400    # the client's default lifetime; bounds the file on disk
HOST_QUOTA_MESSAGES = 300           # per inbox and per day
HOST_QUOTA_BYTES = 4 * 1024 * 1024  # per inbox and per day: bounds one /fetch answer in memory
HOST_SQLITE_CACHE_KIB = 2048
HOST_PUBLISH_PER_MINUTE = 60        # same defaults as relay.py
HOST_PUBLISH_PER_SENDER = 10

_LOOPBACK_ONLY = "Le relais hôte n'écoute que sur 127.0.0.1."
_ALREADY_RUNNING = "Le mode hôte tourne déjà sur ce PC."


class HostError(Exception):
    pass


class HostRelayHandler(relay.RelayHandler):
    """relay.RelayHandler with an idle timeout and no per-request log lines."""
    timeout = HOST_IDLE_TIMEOUT_SECONDS

    def log_message(self, fmt, *args):
        pass

    def address_string(self):
        return "tor"


class LoopbackRelayServer(relay.RelayUnixHTTPServer):
    """relay.py's server (same connection cap), on a TCP port of 127.0.0.1 only."""
    address_family = socket.AF_INET
    allow_reuse_address = False  # on Windows it would let another program take the port

    def __init__(self, server_address, RequestHandlerClass, max_concurrent_connections: int = HOST_MAX_CONNECTIONS):
        if not (isinstance(server_address, tuple) and len(server_address) == 2
                and server_address[0] == LOOPBACK):
            raise ValueError(_LOOPBACK_ONLY)
        self._connection_semaphore = threading.BoundedSemaphore(max_concurrent_connections)
        # Skips RelayUnixHTTPServer.__init__, whose only extra step is refusing
        # platforms without AF_UNIX.
        http.server.HTTPServer.__init__(self, server_address, RequestHandlerClass)

    def server_bind(self):
        exclusive = getattr(socket, "SO_EXCLUSIVEADDRUSE", None)
        if exclusive is not None:
            self.socket.setsockopt(socket.SOL_SOCKET, exclusive, 1)
        socketserver.TCPServer.server_bind(self)
        self.server_name = LOOPBACK
        self.server_port = self.server_address[1]


class HostedRelay:
    """A running host relay: .port, .server, .db; stop() ends everything it started."""

    def __init__(self, server, db, cleanup, thread, saved_ttl):
        self.server, self.db, self._cleanup, self._thread = server, db, cleanup, thread
        self.port = server.server_address[1]
        self._saved_ttl = saved_ttl
        self._stopped = False

    def stop(self) -> None:
        if self._stopped:
            return
        self._stopped = True
        self._cleanup.stop()
        self.server.shutdown()
        self.server.server_close()
        self._thread.join(timeout=5)
        self._cleanup._thread.join(timeout=5)
        with relay.DB_LOCK:
            self.db.close()
        relay._MIN_TTL_SECONDS, relay._MAX_TTL_SECONDS, relay._MAX_FETCH_IDS = self._saved_ttl


def start_relay(db_path: str, port: int = 0, *,
                max_connections: int = HOST_MAX_CONNECTIONS,
                idle_timeout: float = HOST_IDLE_TIMEOUT_SECONDS,
                quota_messages: int = HOST_QUOTA_MESSAGES,
                quota_bytes: int = HOST_QUOTA_BYTES,
                publish_per_minute: float = HOST_PUBLISH_PER_MINUTE,
                publish_per_sender: float = HOST_PUBLISH_PER_SENDER,
                cleanup_interval: int = relay.DEFAULT_CLEANUP_INTERVAL_SECONDS) -> HostedRelay:
    """Start the relay on 127.0.0.1:port (0 = any free port) and return at once."""
    saved_ttl = (relay._MIN_TTL_SECONDS, relay._MAX_TTL_SECONDS, relay._MAX_FETCH_IDS)
    # Same globals relay.main sets from --max-ttl; restored by stop().
    relay._MAX_TTL_SECONDS = HOST_MAX_TTL_SECONDS
    relay._MAX_FETCH_IDS = -(-HOST_MAX_TTL_SECONDS // 86400) + 3
    db = server = None
    try:
        db = relay.init_db(db_path)
        db.execute(f"PRAGMA cache_size = -{HOST_SQLITE_CACHE_KIB}")
        handler = type("HostRelayHandlerTimed", (HostRelayHandler,), {"timeout": idle_timeout})
        server = LoopbackRelayServer((LOOPBACK, port), handler, max_concurrent_connections=max_connections)
        server.db = db
        server.gossip_ctx = None
        server.client_publish_limiter = ratelimit.RateLimiter(
            global_capacity=publish_per_minute,
            global_refill_per_second=ratelimit.per_minute(publish_per_minute),
            per_identity_capacity=publish_per_sender,
            per_identity_refill_per_second=ratelimit.per_minute(publish_per_sender),
        )
        server.recipient_quota_max_messages = quota_messages
        server.recipient_quota_max_bytes = quota_bytes
        cleanup = relay._CleanupJob(db=db, db_lock=relay.DB_LOCK,
                                    max_ttl_seconds=HOST_MAX_TTL_SECONDS, interval_s=cleanup_interval)
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.2},
                                  daemon=True, name="host-relay")
        thread.start()
        cleanup.start()
    except BaseException:
        if server is not None:
            server.server_close()
        if db is not None:
            db.close()
        relay._MIN_TTL_SECONDS, relay._MAX_TTL_SECONDS, relay._MAX_FETCH_IDS = saved_ttl
        raise
    return HostedRelay(server, db, cleanup, thread, saved_ttl)


def single_instance(lock_path):
    """Hold an exclusive lock on lock_path; the OS frees it if the process dies.
    Returns the open file: keep it, close it to release. Raises HostError."""
    lock_path = Path(lock_path)
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    handle = open(lock_path, "a+b")
    try:
        if os.name == "nt":
            import msvcrt
            handle.seek(0)
            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        handle.close()
        raise HostError(_ALREADY_RUNNING) from None
    return handle
