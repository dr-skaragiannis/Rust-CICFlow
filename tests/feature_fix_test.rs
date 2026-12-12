use cicflowmeter::flow::generator::FlowGenerator;
use cicflowmeter::packet::info::BasicPacketInfo;
use std::net::IpAddr;

// Flags tuple: (fin, syn, rst, psh, ack, urg, ece, cwr)
const ACK: (bool, bool, bool, bool, bool, bool, bool, bool) =
    (false, false, false, false, true, false, false, false);
const FIN_ACK: (bool, bool, bool, bool, bool, bool, bool, bool) =
    (true, false, false, false, true, false, false, false);

fn pkt(
    id: u64,
    fwd: bool,
    ts: i64,
    window: u32,
    flags: (bool, bool, bool, bool, bool, bool, bool, bool),
) -> BasicPacketInfo {
    let a: IpAddr = "10.0.0.1".parse().unwrap();
    let b: IpAddr = "10.0.0.2".parse().unwrap();
    if fwd {
        BasicPacketInfo::new(id, a, b, vec![10, 0, 0, 1], vec![10, 0, 0, 2], 1234, 80, 6, ts, 10, 20, window, flags)
    } else {
        BasicPacketInfo::new(id, b, a, vec![10, 0, 0, 2], vec![10, 0, 0, 1], 80, 1234, 6, ts, 10, 20, window, flags)
    }
}

fn generator(compat: bool) -> FlowGenerator {
    FlowGenerator::new(true, 120_000_000, 5_000_000, None, compat)
}

#[test]
fn bwd_init_win_is_first_backward_window_in_default_mode() {
    let mut gen = generator(false);
    gen.add_packet(pkt(1, true, 0, 1000, ACK));
    gen.add_packet(pkt(2, false, 10, 2000, ACK));
    gen.add_packet(pkt(3, false, 20, 3000, ACK));
    let flows = gen.finish_all_flows();
    assert_eq!(flows.len(), 1);
    assert_eq!(flows[0].init_win_bytes_backward, 2000);
}

#[test]
fn bwd_init_win_is_last_backward_window_in_compat_mode() {
    let mut gen = generator(true);
    gen.add_packet(pkt(1, true, 0, 1000, ACK));
    gen.add_packet(pkt(2, false, 10, 2000, ACK));
    gen.add_packet(pkt(3, false, 20, 3000, ACK));
    let flows = gen.finish_all_flows();
    assert_eq!(flows[0].init_win_bytes_backward, 3000);
}

#[test]
fn repeated_fin_does_not_block_close() {
    let mut gen = generator(false);
    gen.add_packet(pkt(1, true, 0, 1000, ACK));
    gen.add_packet(pkt(2, false, 10, 1000, ACK));
    gen.add_packet(pkt(3, true, 20, 1000, FIN_ACK));
    gen.add_packet(pkt(4, true, 30, 1000, FIN_ACK)); // retransmitted FIN
    assert_eq!(gen.total_finished_flows(), 0);
    gen.add_packet(pkt(5, false, 40, 1000, FIN_ACK)); // opposing FIN closes
    assert_eq!(gen.total_finished_flows(), 1);
    assert_eq!(gen.active_flow_count(), 0);
    let flows = gen.get_finished_flows();
    assert_eq!(flows[0].packet_count(), 5);
}

#[test]
fn final_active_period_is_recorded_in_default_mode() {
    let mut gen = generator(false);
    // One burst of 3 s, no idle gap.
    gen.add_packet(pkt(1, true, 0, 1000, ACK));
    gen.add_packet(pkt(2, false, 1_000_000, 1000, ACK));
    gen.add_packet(pkt(3, true, 3_000_000, 1000, ACK));
    let flows = gen.finish_all_flows();
    let active = &flows[0].subflow.flow_active_stats;
    assert_eq!(active.max(), 3_000_000.0);
    assert_eq!(active.mean(), 3_000_000.0);
}

#[test]
fn final_active_period_is_not_recorded_in_compat_mode() {
    let mut gen = generator(true);
    gen.add_packet(pkt(1, true, 0, 1000, ACK));
    gen.add_packet(pkt(2, false, 1_000_000, 1000, ACK));
    gen.add_packet(pkt(3, true, 3_000_000, 1000, ACK));
    let flows = gen.finish_all_flows();
    assert_eq!(flows[0].subflow.flow_active_stats.max(), 0.0);
}

#[test]
fn both_active_periods_are_recorded_around_an_idle_gap() {
    let mut gen = generator(false);
    gen.add_packet(pkt(1, true, 0, 1000, ACK));
    gen.add_packet(pkt(2, false, 2_000_000, 1000, ACK)); // active 0..2 s
    gen.add_packet(pkt(3, true, 10_000_000, 1000, ACK)); // idle 8 s
    gen.add_packet(pkt(4, false, 11_000_000, 1000, ACK)); // active 10..11 s
    let flows = gen.finish_all_flows();
    let sub = &flows[0].subflow;
    assert_eq!(sub.flow_active_stats.max(), 2_000_000.0);
    assert_eq!(sub.flow_active_stats.min(), 1_000_000.0);
    assert_eq!(sub.flow_idle_stats.max(), 8_000_000.0);
}
