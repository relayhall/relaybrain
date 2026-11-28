"""Process-local health for the periodic lifecycle snapshot refresh."""
import threading


class LifecycleRefresh:
    def __init__(self, reconciler, snapshot_file, initial_ok, interval=5):
        self.reconciler = reconciler
        self.snapshot_file = snapshot_file
        self.interval = interval
        self._ready = bool(initial_ok)
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread = None

    def start(self):
        if self._thread is not None:
            raise RuntimeError("lifecycle refresh already started")
        self._thread = threading.Thread(target=self._run, name="relaybrain-lifecycle-refresh", daemon=True)
        self._thread.start()

    def stop(self):
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=5.5)

    def _run(self):
        while not self._stop.wait(self.interval):
            try:
                ready = self.reconciler.apply_file(self.snapshot_file) is True
            except Exception:
                # A failed denial write can escape Lifecycle.apply_file when control.db
                # is read-only. Keep retrying; never report stale success as readiness.
                ready = False
            with self._lock:
                self._ready = ready

    def health(self):
        with self._lock:
            ready = self._ready
        ready = ready and not self._stop.is_set() and self._thread is not None and self._thread.is_alive()
        return {"ready": True} if ready else {"ready": False, "reason": "lifecycle_refresh_failed"}
