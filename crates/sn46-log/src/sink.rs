//! Getting lines out without slowing a request down.

use std::collections::HashMap;
use std::io::Write;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, Mutex};

use sn46_types::ids::UnixMillis;

use crate::access::Access;
use crate::{Event, Level, render};

/// Most lines the queue may hold: at 200 bytes a line, about 200 MB.
pub const QUEUE_LINES_MAX: usize = 1_000_000;

/// Hands lines to one writer thread through a bounded queue. `log` never blocks and never allocates
/// more than the line: when the queue is full the line is counted in `dropped`, and the service
/// logs that count as its own event.
#[derive(Debug)]
pub struct Logger {
    tx: SyncSender<String>,
    min: Level,
    dropped: Arc<AtomicU64>,
    throttle: Mutex<HashMap<&'static str, Window>>,
}

#[derive(Debug, Default)]
struct Window {
    second: u64,
    written: u32,
    suppressed: u64,
}

impl Logger {
    /// `out` is normally standard output: the journal adds the unit and its own timestamp, and the
    /// watcher reads the journal. The second value is joined at shutdown so the last lines are
    /// written.
    pub fn start(
        out: impl Write + Send + 'static,
        min: Level,
        queue: usize,
    ) -> std::io::Result<(Arc<Self>, std::thread::JoinHandle<()>)> {
        debug_assert!(queue >= 1, "a queue of zero would drop every line");
        debug_assert!(queue <= QUEUE_LINES_MAX, "an unbounded queue is memory without a limit");
        let (tx, rx) = sync_channel::<String>(queue);
        let handle = std::thread::Builder::new()
            .name("log-writer".into())
            .spawn(move || write_all(rx, out))?;
        let logger = Self {
            tx,
            min,
            dropped: Arc::new(AtomicU64::new(0)),
            throttle: Mutex::new(HashMap::new()),
        };
        Ok((Arc::new(logger), handle))
    }

    pub fn log(&self, at: UnixMillis, event: &impl Event) {
        let spec = event.spec();
        if spec.level < self.min {
            return;
        }
        // Per-event rate limit: a flood of one event becomes `max_per_sec` lines plus a
        // `suppressed=` count.
        let suppressed = {
            let mut t = self.throttle.lock().unwrap_or_else(|e| e.into_inner());
            let w = t.entry(spec.name).or_default();
            let second = at.get() / 1_000;
            if w.second != second {
                w.second = second;
                w.written = 0;
            }
            if w.written >= spec.max_per_sec {
                w.suppressed = w.suppressed.saturating_add(1);
                return;
            }
            w.written = w.written.saturating_add(1);
            std::mem::take(&mut w.suppressed)
        };
        let mut line = String::with_capacity(192);
        render(at, event, suppressed, &mut line);
        self.send(line);
    }

    /// The access line is never throttled: it is the usage record `relay-usage` reads.
    pub fn access(&self, a: &Access) {
        let mut line = String::with_capacity(256);
        a.line(&mut line);
        self.send(line);
    }

    fn send(&self, mut line: String) {
        debug_assert!(!line.is_empty());
        debug_assert!(
            !line.contains('\n'),
            "a line break inside a line would be read as two events"
        );
        line.push('\n');
        if let Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) = self.tx.try_send(line) {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Lines dropped since the last call. The service reports a non-zero value as its `LogDropped`
    /// event.
    pub fn take_dropped(&self) -> u64 {
        self.dropped.swap(0, Ordering::Relaxed)
    }
}

fn write_all(rx: Receiver<String>, mut out: impl Write) {
    // Write everything that is queued, then flush once: one system call per burst, not per line.
    while let Ok(first) = rx.recv() {
        let _ = out.write_all(first.as_bytes());
        while let Ok(next) = rx.try_recv() {
            let _ = out.write_all(next.as_bytes());
        }
        let _ = out.flush();
    }
}
