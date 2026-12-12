use crate::flow::basic_flow::BasicFlow;
use crate::flow::hashtable::{FlowTable, HashBackend};
use crate::packet::info::BasicPacketInfo;
use std::collections::VecDeque;
use std::sync::Arc;

pub type FlowCallback = Arc<dyn Fn(BasicFlow) + Send + Sync>;

pub struct FlowGenerator {
    bidirectional: bool,
    flow_timeout: i64,      // microseconds (default 120,000,000)
    activity_timeout: i64,  // microseconds (default 5,000,000)
    current_flows: FlowTable,
    finished_flows: Vec<BasicFlow>,
    listener: Option<FlowCallback>,
    finished_flow_count: u64,
    label: Option<String>,
    compat_mode: bool,
    min_packets_per_flow: u64,
    // Flows in creation order as (start time, key). Start times are
    // non-decreasing in this queue, so expired flows are always at the front
    // and the sweep is amortised O(1) per packet. Entries whose flow has
    // already ended (FIN/RST/replacement) are skipped when they reach the front.
    expiry_queue: VecDeque<(i64, String)>,
    // Capture clock: the largest packet timestamp seen so far.
    clock: i64,
    // Upper bound on active flows (0 = unbounded). When the table is full the
    // oldest flow (front of the expiry queue) is exported early to make room.
    max_flows: usize,
    evicted_flows: u64,
}

impl FlowGenerator {
    pub fn new(
        bidirectional: bool,
        flow_timeout: i64,
        activity_timeout: i64,
        label: Option<String>,
        compat_mode: bool,
    ) -> Self {
        Self::with_backend(
            bidirectional,
            flow_timeout,
            activity_timeout,
            label,
            compat_mode,
            HashBackend::default(),
        )
    }

    /// Construct a generator with an explicit active-flow-table hash backend.
    ///
    /// The backend only changes key hashing; flow identity, expiry, TCP
    /// lifecycle and feature mathematics are identical across backends.
    pub fn with_backend(
        bidirectional: bool,
        flow_timeout: i64,
        activity_timeout: i64,
        label: Option<String>,
        compat_mode: bool,
        backend: HashBackend,
    ) -> Self {
        Self {
            bidirectional,
            flow_timeout,
            activity_timeout,
            current_flows: FlowTable::new(backend),
            finished_flows: Vec::new(),
            listener: None,
            finished_flow_count: 0,
            label,
            compat_mode,
            min_packets_per_flow: 2, // CICFlowMeter standard ignores 1-packet flows
            expiry_queue: VecDeque::new(),
            clock: i64::MIN,
            max_flows: 0,
            evicted_flows: 0,
        }
    }

    /// Bound the active-flow table to `max_flows` entries (0 = unbounded).
    pub fn set_max_flows(&mut self, max_flows: usize) {
        self.max_flows = max_flows;
    }

    /// Flows exported early because the table reached `max_flows`.
    pub fn evicted_flows(&self) -> u64 {
        self.evicted_flows
    }

    /// Export the oldest live flow. Queue entries of flows that already ended
    /// are discarded on the way, so the cost is amortised O(1).
    fn evict_oldest(&mut self) {
        while let Some((start, key)) = self.expiry_queue.pop_front() {
            let live = self
                .current_flows
                .get(&key)
                .map(|f| f.flow_start_time == start)
                .unwrap_or(false);
            if live {
                let flow = self.current_flows.remove(&key).unwrap();
                self.evicted_flows += 1;
                if flow.packet_count() >= self.min_packets_per_flow {
                    self.emit_flow(flow);
                }
                return;
            }
        }
    }

    /// Evict every flow whose age on the capture clock exceeds the flow
    /// timeout, even if no further packet for it arrives. Without this sweep an
    /// idle flow would stay in the table until end of capture.
    fn expire_flows(&mut self, now: i64) {
        if now > self.clock {
            self.clock = now;
        }
        while let Some((start, _)) = self.expiry_queue.front() {
            if self.clock - *start <= self.flow_timeout {
                break;
            }
            let (start, key) = self.expiry_queue.pop_front().unwrap();
            let live = self
                .current_flows
                .get_mut(&key)
                .map(|f| f.flow_start_time == start)
                .unwrap_or(false);
            if live {
                let flow = self.current_flows.remove(&key).unwrap();
                if flow.packet_count() >= self.min_packets_per_flow {
                    self.emit_flow(flow);
                }
            }
        }
    }

    fn insert_new_flow(&mut self, key: String, flow: BasicFlow) {
        if self.max_flows > 0 && self.current_flows.len() >= self.max_flows {
            self.evict_oldest();
        }
        self.expiry_queue.push_back((flow.flow_start_time, key.clone()));
        self.current_flows.insert(key, flow);
        // Flows closed by FIN/RST leave their queue entry behind until it reaches
        // the front. Under a scan or flood of short flows those entries would
        // accumulate for a whole flow timeout, so drop them once they outnumber
        // the live flows; the queue then never exceeds about twice the table.
        if self.expiry_queue.len() > 2 * self.current_flows.len() + 1024 {
            let flows = &self.current_flows;
            self.expiry_queue.retain(|(start, key)| {
                flows.get(key).map(|f| f.flow_start_time == *start).unwrap_or(false)
            });
        }
    }

    pub fn set_min_packets_per_flow(&mut self, min_pkts: u64) {
        self.min_packets_per_flow = min_pkts;
    }

    pub fn set_flow_listener<F>(&mut self, callback: F)
    where
        F: Fn(BasicFlow) + Send + Sync + 'static,
    {
        self.listener = Some(Arc::new(callback));
    }

    pub fn add_packet(&mut self, packet: BasicPacketInfo) {
        let fwd_id = packet.fwd_flow_id();
        let bwd_id = packet.bwd_flow_id();
        let current_ts = packet.timestamp;
        self.expire_flows(current_ts);

        let existing_key = if self.current_flows.contains_key(&fwd_id) {
            Some(fwd_id.clone())
        } else if self.current_flows.contains_key(&bwd_id) {
            Some(bwd_id.clone())
        } else {
            None
        };

        if let Some(key) = existing_key {
            let mut flow = self.current_flows.remove(&key).unwrap();

            // Check flow timeout
            if (current_ts - flow.flow_start_time) > self.flow_timeout {
                if flow.packet_count() >= self.min_packets_per_flow {
                    self.emit_flow(flow);
                }

                // Create new flow with current packet
                let new_flow = BasicFlow::new(
                    &packet,
                    self.bidirectional,
                    self.activity_timeout,
                    self.label.as_deref(),
                    self.compat_mode,
                );
                self.insert_new_flow(fwd_id, new_flow);
            } else if packet.flag_fin {
                let is_forward = packet.is_forward_packet(&flow.src_bytes);
                if self.compat_mode {
                    // Legacy Java CICFlowMeter v4.0 semantics: the flow is torn
                    // down as soon as the *first* FIN arrives from either
                    // direction. This reproduces the well-documented asymmetric
                    // single-FIN bug that fragments bidirectional sessions into
                    // multiple unidirectional-looking records.
                    if is_forward {
                        flow.set_fwd_fin();
                    } else {
                        flow.set_bwd_fin();
                    }
                    let t = flow.effective_ts(current_ts);
                    flow.subflow.update_active_idle_time(t);
                    flow.add_packet(&packet);
                    if flow.packet_count() >= self.min_packets_per_flow {
                        self.emit_flow(flow);
                    } else {
                        self.current_flows.insert(key, flow);
                    }
                } else if is_forward {
                    // Default: symmetric teardown FSM requiring a FIN from each
                    // side. A repeated FIN from one side does not block the close.
                    if flow.set_fwd_fin() == 1 {
                        if flow.b_fin_cnt > 0 {
                            flow.add_packet(&packet);
                            if flow.packet_count() >= self.min_packets_per_flow {
                                self.emit_flow(flow);
                            }
                        } else {
                            let t = flow.effective_ts(current_ts);
                    flow.subflow.update_active_idle_time(t);
                            flow.add_packet(&packet);
                            self.current_flows.insert(key, flow);
                        }
                    } else {
                        // Already had fwd FIN
                        flow.add_packet(&packet);
                        self.current_flows.insert(key, flow);
                    }
                } else if flow.set_bwd_fin() == 1 {
                    if flow.f_fin_cnt > 0 {
                        flow.add_packet(&packet);
                        if flow.packet_count() >= self.min_packets_per_flow {
                            self.emit_flow(flow);
                        }
                    } else {
                        let t = flow.effective_ts(current_ts);
                    flow.subflow.update_active_idle_time(t);
                        flow.add_packet(&packet);
                        self.current_flows.insert(key, flow);
                    }
                } else {
                    // Already had bwd FIN
                    flow.add_packet(&packet);
                    self.current_flows.insert(key, flow);
                }
            } else if packet.flag_rst {
                flow.add_packet(&packet);
                if flow.packet_count() >= self.min_packets_per_flow {
                    self.emit_flow(flow);
                }
            } else {
                let is_fwd = packet.is_forward_packet(&flow.src_bytes);
                if is_fwd && flow.f_fin_cnt == 0 {
                    let t = flow.effective_ts(current_ts);
                    flow.subflow.update_active_idle_time(t);
                    flow.add_packet(&packet);
                    self.current_flows.insert(key, flow);
                } else if !is_fwd && flow.b_fin_cnt == 0 {
                    let t = flow.effective_ts(current_ts);
                    flow.subflow.update_active_idle_time(t);
                    flow.add_packet(&packet);
                    self.current_flows.insert(key, flow);
                } else {
                    // Flow is partially closed
                    flow.add_packet(&packet);
                    self.current_flows.insert(key, flow);
                }
            }
        } else {
            let flow = BasicFlow::new(
                &packet,
                self.bidirectional,
                self.activity_timeout,
                self.label.as_deref(),
                self.compat_mode,
            );
            self.insert_new_flow(fwd_id, flow);
        }
    }

    /// Commit the active period still open when a record is exported. Java
    /// v4.0 never does this, so --compat leaves it out.
    fn close_active_period(flow: &mut BasicFlow, compat_mode: bool, flow_timeout: i64) {
        if !compat_mode {
            flow.subflow.end_active_idle_time(
                flow.flow_last_seen,
                flow.flow_start_time,
                flow_timeout,
                true,
            );
        }
    }

    fn emit_flow(&mut self, mut flow: BasicFlow) {
        Self::close_active_period(&mut flow, self.compat_mode, self.flow_timeout);
        self.finished_flow_count += 1;
        if let Some(ref listener) = self.listener {
            listener(flow);
        } else {
            self.finished_flows.push(flow);
        }
    }

    /// Flushes all remaining active flows at the end of capture
    pub fn finish_all_flows(&mut self) -> Vec<BasicFlow> {
        let mut flushed = Vec::new();
        self.expiry_queue.clear();
        for (_, mut flow) in self.current_flows.drain() {
            if flow.packet_count() >= self.min_packets_per_flow {
                Self::close_active_period(&mut flow, self.compat_mode, self.flow_timeout);
                if let Some(ref listener) = self.listener {
                    listener(flow);
                } else {
                    flushed.push(flow);
                }
                self.finished_flow_count += 1;
            }
        }
        flushed
    }

    pub fn get_finished_flows(&mut self) -> Vec<BasicFlow> {
        std::mem::take(&mut self.finished_flows)
    }

    pub fn total_finished_flows(&self) -> u64 {
        self.finished_flow_count
    }

    pub fn active_flow_count(&self) -> usize {
        self.current_flows.len()
    }
}
