"""Receive local OS interface statistics without opening a network connection."""
from collections import deque
from datetime import datetime, timezone
from threading import Event, Lock, Thread
from time import monotonic
from uuid import uuid4

FIELDS = ("bytes_recv", "bytes_sent", "packets_recv", "packets_sent", "errin", "errout", "dropin", "dropout")
WINDOW = 300
INTERVAL = 2
DURATION = 300


class MonitorError(Exception):
    pass


def counters():
    try:
        import psutil
    except ImportError as exc:
        raise MonitorError("Install the monitor extra from the project folder with pip install -e '.[monitor]'.") from exc
    try:
        # Raw counters allow a reset to be distinguished from a huge traffic burst.
        rows = psutil.net_io_counters(pernic=True, nowrap=False)
    except (OSError, psutil.Error, NotImplementedError) as exc:
        raise MonitorError("Could not read local network adapter statistics.") from exc
    return {key: {k: getattr(row, k) for k in FIELDS} for key, row in rows.items()}


def validate(interface, interval, duration):
    if not isinstance(interface, str) or not interface.strip():
        raise MonitorError("Select a local interface.")
    if type(interval) is not int or not 1 <= interval <= 60:
        raise MonitorError("Interval must be 1 to 60 seconds.")
    if type(duration) is not int or not (duration == 0 or interval <= duration <= 86400):
        raise MonitorError("Use 0 for manual stop or a duration from one interval to 86400 seconds.")


def read(interface):
    current = counters().get(interface)
    if current is None:
        raise MonitorError("Interface unavailable. Refresh the adapter list.")
    return current


def utc():
    return datetime.now(timezone.utc).isoformat()


class Session:
    """One sampler, independent of the job manager and all output directories."""

    def __init__(self, interface, interval=INTERVAL, duration=DURATION):
        validate(interface, interval, duration)
        self.interface, self.interval, self.duration = interface, interval, duration
        self.id = uuid4().hex
        self.stop = Event()
        self.lock = Lock()
        self.samples = deque(maxlen=WINDOW)
        self.total = dict.fromkeys(FIELDS, 0)
        self.count = self.resets = 0
        self.previous = read(interface)
        self.started = utc()
        self.origin = self.last = monotonic()
        self.state = "running"
        self.error = None

    def snapshot(self):
        with self.lock:
            return dict(id=self.id, state=self.state, interface=self.interface, started=self.started,
                        duration=self.duration, interval=self.interval, totals=self.total.copy(),
                        samples=list(self.samples), count=self.count, resets=self.resets, error=self.error)

    def sample(self):
        row = read(self.interface)
        now = monotonic()
        seconds = now - self.last
        if seconds <= 0:
            raise MonitorError("Sampling clock did not advance.")
        delta = {k: row[k] - self.previous[k] for k in FIELDS}
        reset = any(v < 0 for v in delta.values())
        record = dict(time=utc(), elapsed=now - self.origin, seconds=seconds, reset=reset)
        if not reset:
            record.update(delta, rx_bps=8 * delta["bytes_recv"] / seconds,
                          tx_bps=8 * delta["bytes_sent"] / seconds,
                          rx_pps=delta["packets_recv"] / seconds, tx_pps=delta["packets_sent"] / seconds)
        with self.lock:
            if reset:
                self.resets += 1
            else:
                for k in FIELDS:
                    self.total[k] += delta[k]
            self.previous, self.last = row, now
            self.count += 1
            self.samples.append(record)
        return record

    def run(self, emit=None):
        state, error = "stopped", None
        try:
            while not self.stop.is_set():
                delay = self.interval
                if self.duration:
                    remaining = self.duration - (monotonic() - self.origin)
                    if remaining <= 0:
                        state = "completed"
                        break
                    delay = min(remaining, delay)
                if self.stop.wait(delay):
                    break
                record = self.sample()
                if emit:
                    emit(record)
        except MonitorError as exc:
            state, error = "failed", str(exc)
        except Exception:
            state, error = "failed", "Local sampling failed."
            if emit:
                raise
        finally:
            with self.lock:
                self.state, self.error = state, error


class Service:
    """One independent live session per local Web server, shared by its tabs."""

    def __init__(self):
        self.lock = Lock()
        self.current = None

    def status(self):
        with self.lock:
            return self.current.snapshot() if self.current else {"state": "idle"}

    def start(self, **options):
        with self.lock:
            if self.current and self.current.snapshot()["state"] == "running":
                raise MonitorError("A monitor is already running.")
            session = Session(**options)
            worker = Thread(target=session.run, name="interface-monitor", daemon=True)
            worker.start()
            self.current = session
            return session.snapshot()

    def stop(self, identifier):
        with self.lock:
            if not self.current or identifier != self.current.id:
                raise MonitorError("The monitor session changed. Refresh its status.")
            self.current.stop.set()
            return self.current.snapshot()
