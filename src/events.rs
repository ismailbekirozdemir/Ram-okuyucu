use std::collections::{HashMap, HashSet, VecDeque};

use crate::format::{format_bytes, format_delta_bytes};
use crate::memory::{get_local_hms, ProcessInfo};

const MAX_EVENT_HISTORY: usize = 500;
const DEFAULT_MEM_THRESHOLD_BYTES: u64 = 1024 * 1024; // 1 MiB
const DEFAULT_PAGEFAULT_BURST: u32 = 500;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RamEventKind {
    Started,
    Exited,
    MemGrow,
    MemShrink,
    PageFaultBurst,
}

impl RamEventKind {
    pub fn tag_tr(self) -> &'static str {
        match self {
            RamEventKind::Started => "BAŞLADI",
            RamEventKind::Exited => "KAPANDI",
            RamEventKind::MemGrow => "RAM+   ",
            RamEventKind::MemShrink => "RAM-   ",
            RamEventKind::PageFaultBurst => "FAULT! ",
        }
    }
}

#[derive(Clone, Debug)]
pub struct RamEvent {
    pub timestamp: String,
    pub kind: RamEventKind,
    pub pid: u32,
    pub process_name: String,
    pub detail: String,
    pub delta_bytes: i64,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct EventCounts {
    pub started: u64,
    pub exited: u64,
    pub mem_grow: u64,
    pub mem_shrink: u64,
    pub page_fault_burst: u64,
}

impl EventCounts {
    pub fn total(&self) -> u64 {
        self.started + self.exited + self.mem_grow + self.mem_shrink + self.page_fault_burst
    }
}

#[derive(Clone, Debug)]
struct PrevProc {
    name: String,
    working_set: u64,
    private_bytes: u64,
    page_faults: u32,
}

pub struct EventTracker {
    prev: HashMap<u32, PrevProc>,
    history: VecDeque<RamEvent>,
    counts: EventCounts,
    initialized: bool,
    mem_threshold_bytes: u64,
    fault_threshold: u32,
}

impl Default for EventTracker {
    fn default() -> Self {
        Self::new(DEFAULT_MEM_THRESHOLD_BYTES, DEFAULT_PAGEFAULT_BURST)
    }
}

impl EventTracker {
    pub fn new(mem_threshold_bytes: u64, fault_threshold: u32) -> Self {
        Self {
            prev: HashMap::new(),
            history: VecDeque::with_capacity(MAX_EVENT_HISTORY),
            counts: EventCounts::default(),
            initialized: false,
            mem_threshold_bytes: mem_threshold_bytes.max(1024),
            fault_threshold: fault_threshold.max(1),
        }
    }

    pub fn history(&self) -> &VecDeque<RamEvent> {
        &self.history
    }

    pub fn counts(&self) -> EventCounts {
        self.counts
    }

    pub fn clear_history(&mut self) {
        self.history.clear();
        self.counts = EventCounts::default();
    }

    #[cfg(test)]
    pub fn is_initialized(&self) -> bool {
        self.initialized
    }

    /// Compares `procs` against the previous snapshot, fills `delta_*` fields on each
    /// `ProcessInfo`, records any newly observed RAM events, and returns those new events.
    pub fn update(&mut self, procs: &mut [ProcessInfo]) -> Vec<RamEvent> {
        let now = get_local_hms();
        self.update_with_timestamp(procs, &now)
    }

    pub fn update_with_timestamp(
        &mut self,
        procs: &mut [ProcessInfo],
        timestamp: &str,
    ) -> Vec<RamEvent> {
        let mut emitted = Vec::new();
        let mut seen_pids = HashSet::with_capacity(procs.len());
        let thresh = self.mem_threshold_bytes as i64;

        for p in procs.iter_mut() {
            seen_pids.insert(p.pid);
            if let Some(old) = self.prev.get(&p.pid) {
                let d_ws = (p.working_set as i128 - old.working_set as i128)
                    .clamp(i64::MIN as i128, i64::MAX as i128) as i64;
                let d_priv = (p.private_bytes as i128 - old.private_bytes as i128)
                    .clamp(i64::MIN as i128, i64::MAX as i128) as i64;
                let d_faults = p.page_faults.saturating_sub(old.page_faults);

                p.delta_ws = d_ws;
                p.delta_private = d_priv;
                p.delta_faults = d_faults;

                if self.initialized {
                    let sig_delta = if d_ws.abs() >= thresh {
                        Some(("WS", d_ws))
                    } else if d_priv.abs() >= thresh {
                        Some(("Özel", d_priv))
                    } else {
                        None
                    };

                    if let Some((metric, delta)) = sig_delta {
                        let kind = if delta >= 0 {
                            RamEventKind::MemGrow
                        } else {
                            RamEventKind::MemShrink
                        };
                        let detail = format!(
                            "{} {} (WS: {}, Özel: {})",
                            metric,
                            format_delta_bytes(delta),
                            format_bytes(p.working_set),
                            format_bytes(p.private_bytes)
                        );
                        emitted.push(RamEvent {
                            timestamp: timestamp.to_string(),
                            kind,
                            pid: p.pid,
                            process_name: p.name.clone(),
                            detail,
                            delta_bytes: delta,
                        });
                    }

                    if d_faults >= self.fault_threshold {
                        emitted.push(RamEvent {
                            timestamp: timestamp.to_string(),
                            kind: RamEventKind::PageFaultBurst,
                            pid: p.pid,
                            process_name: p.name.clone(),
                            detail: format!(
                                "+{} sayfa hatası (WS: {})",
                                d_faults,
                                format_bytes(p.working_set)
                            ),
                            delta_bytes: 0,
                        });
                    }
                }
            } else if self.initialized {
                let ws_signed = (p.working_set as u128).min(i64::MAX as u128) as i64;
                emitted.push(RamEvent {
                    timestamp: timestamp.to_string(),
                    kind: RamEventKind::Started,
                    pid: p.pid,
                    process_name: p.name.clone(),
                    detail: format!(
                        "Yeni süreç RAM'e yüklendi (WS: {}, Thread: {})",
                        format_bytes(p.working_set),
                        p.thread_count
                    ),
                    delta_bytes: ws_signed,
                });
            }
        }

        if self.initialized {
            let mut exited: Vec<(u32, PrevProc)> = self
                .prev
                .iter()
                .filter(|(pid, _)| !seen_pids.contains(pid))
                .map(|(&pid, prev)| (pid, prev.clone()))
                .collect();
            exited.sort_by_key(|(pid, _)| *pid);

            for (pid, old) in exited {
                let released = -((old.working_set as u128).min(i64::MAX as u128) as i64);
                emitted.push(RamEvent {
                    timestamp: timestamp.to_string(),
                    kind: RamEventKind::Exited,
                    pid,
                    process_name: old.name,
                    detail: format!("Süreç sonlandı (Son WS: {})", format_bytes(old.working_set)),
                    delta_bytes: released,
                });
            }
        }

        self.prev.clear();
        for p in procs.iter() {
            self.prev.insert(
                p.pid,
                PrevProc {
                    name: p.name.clone(),
                    working_set: p.working_set,
                    private_bytes: p.private_bytes,
                    page_faults: p.page_faults,
                },
            );
        }

        self.initialized = true;

        for ev in &emitted {
            match ev.kind {
                RamEventKind::Started => self.counts.started += 1,
                RamEventKind::Exited => self.counts.exited += 1,
                RamEventKind::MemGrow => self.counts.mem_grow += 1,
                RamEventKind::MemShrink => self.counts.mem_shrink += 1,
                RamEventKind::PageFaultBurst => self.counts.page_fault_burst += 1,
            }
            if self.history.len() >= MAX_EVENT_HISTORY {
                self.history.pop_back();
            }
            self.history.push_front(ev.clone());
        }

        emitted
    }
}
