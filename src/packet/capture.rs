// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Fuminori -Tany- Tanizaki

use super::os::calculate_l2_offset;
use super::parser::{process_ip_payload, CidrMatcher};
use pcap::{Capture, Linktype};
use std::{
    sync::mpsc::SyncSender,
    thread,
    time::{Duration, Instant},
};

use super::status::CaptureResult;
use super::BatchUpdate;

/// Pause between empty reads on a non-blocking live capture handle
const IDLE_POLL_INTERVAL: Duration = Duration::from_millis(2);

pub enum CapEngine {
    File(Capture<pcap::Offline>),
    Live(Capture<pcap::Active>),
}

pub fn spawn_capture_thread(
    engine: CapEngine,
    tx: SyncSender<BatchUpdate>,
    ports: Vec<u16>,
    replay_speed: f64,
    omit_nets: Vec<CidrMatcher>,
    observe_net: Option<CidrMatcher>,
) -> thread::JoinHandle<CaptureResult> {
    thread::spawn(move || {
        let mut batch = Vec::with_capacity(10000);
        let mut last_flush = Instant::now();
        let flush_interval = Duration::from_millis(16);

        match engine {
            CapEngine::File(mut cap) => {
                let datalink = cap.get_datalink();
                let mut start_pcap_ts: Option<Duration> = None;
                let start_real_ts = Instant::now();
                let mut pps_counter = PpsCounter::default();
                let mut outcome: CaptureResult = Ok(());

                loop {
                    let packet = match cap.next_packet() {
                        Ok(packet) => packet,
                        Err(pcap::Error::NoMorePackets) => break,
                        Err(err) => {
                            outcome = Err(err.to_string());
                            break;
                        }
                    };
                    // tv_usec is i32 on macOS but i64 on Linux, so the conversion is a no-op there
                    #[allow(clippy::useless_conversion)]
                    let usec = i64::from(packet.header.ts.tv_usec);
                    let Some(pkt_ts) = safe_packet_timestamp(packet.header.ts.tv_sec, usec) else {
                        continue;
                    };
                    let pps_to_send = pps_counter.advance(pkt_ts.as_secs());

                    if replay_speed > 0.0 {
                        if start_pcap_ts.is_none() {
                            start_pcap_ts = Some(pkt_ts);
                        }
                        let pcap_elapsed = pkt_ts
                            .checked_sub(start_pcap_ts.unwrap())
                            .unwrap_or(Duration::ZERO)
                            .div_f64(replay_speed);
                        let real_elapsed = start_real_ts.elapsed();

                        if pcap_elapsed > real_elapsed {
                            thread::sleep(pcap_elapsed - real_elapsed);
                        }
                    }

                    if let Some((oct1, oct2, oct3, oct4)) = parse_packet(
                        packet.data,
                        datalink,
                        &ports,
                        &omit_nets,
                        observe_net.as_ref(),
                    ) {
                        // Same definition as live capture: only packets that pass the filters
                        pps_counter.record_match();
                        batch.push((oct1, oct2, oct3, oct4));
                    }

                    if batch.len() >= 10000
                        || last_flush.elapsed() >= flush_interval
                        || pps_to_send.is_some()
                    {
                        let count = batch.len();
                        if tx
                            .send(BatchUpdate {
                                dots: std::mem::take(&mut batch),
                                count,
                                pps_stat: pps_to_send,
                                last_pcap_sec: Some(pps_counter.current_sec() as i64),
                            })
                            .is_err()
                        {
                            break;
                        }
                        last_flush = Instant::now();
                    }
                }
                if !batch.is_empty() || pps_counter.pending() > 0 {
                    let count = batch.len();
                    let _ = tx.send(BatchUpdate {
                        dots: batch,
                        count,
                        pps_stat: Some(pps_counter.pending()),
                        last_pcap_sec: Some(pps_counter.current_sec() as i64),
                    });
                }
                outcome
            }
            CapEngine::Live(mut cap) => {
                let datalink = cap.get_datalink();
                let mut outcome: CaptureResult = Ok(());
                loop {
                    match cap.next_packet() {
                        Ok(packet) => {
                            if let Some((oct1, oct2, oct3, oct4)) = parse_packet(
                                packet.data,
                                datalink,
                                &ports,
                                &omit_nets,
                                observe_net.as_ref(),
                            ) {
                                batch.push((oct1, oct2, oct3, oct4));
                            }
                        }
                        Err(pcap::Error::TimeoutExpired) => {
                            // The handle is non-blocking, so an empty read returns immediately.
                            // Sleep briefly to avoid busy-waiting while the interface is idle.
                            thread::sleep(IDLE_POLL_INTERVAL);
                        }
                        Err(err) => {
                            outcome = Err(err.to_string());
                            break;
                        }
                    }

                    if batch.len() >= 10000 || last_flush.elapsed() >= flush_interval {
                        let count = batch.len();
                        if tx
                            .send(BatchUpdate {
                                dots: std::mem::take(&mut batch),
                                count,
                                pps_stat: None,
                                last_pcap_sec: None,
                            })
                            .is_err()
                        {
                            break;
                        }
                        last_flush = Instant::now();
                    }
                }
                outcome
            }
        }
    })
}

/// Per-second packet counter for PCAP replay.
///
/// Seconds come from packet timestamps, not the wall clock. Only packets that pass
/// every filter are recorded, which matches what live capture reports.
#[derive(Debug, Default)]
struct PpsCounter {
    /// Second currently being counted; 0 means no packet has been seen yet
    current_sec: u64,
    count: usize,
}

impl PpsCounter {
    /// Moves to the second of the next packet.
    /// Returns the finished count of the previous second when a boundary is crossed.
    /// Packets with an older timestamp stay in the current second.
    fn advance(&mut self, pkt_sec: u64) -> Option<usize> {
        if self.current_sec == 0 {
            self.current_sec = pkt_sec;
        }
        if pkt_sec > self.current_sec {
            let finished = self.count;
            self.count = 0;
            self.current_sec = pkt_sec;
            Some(finished)
        } else {
            None
        }
    }

    /// Records one packet that passed all filters
    fn record_match(&mut self) {
        self.count += 1;
    }

    fn current_sec(&self) -> u64 {
        self.current_sec
    }

    /// Count of the second that is still in progress
    fn pending(&self) -> usize {
        self.count
    }
}

fn safe_packet_timestamp(sec: i64, usec: i64) -> Option<Duration> {
    if sec < 0 || !(0..1_000_000).contains(&usec) {
        return None;
    }

    Some(Duration::new(
        u64::try_from(sec).ok()?,
        u32::try_from(usec).ok()?.checked_mul(1_000)?,
    ))
}

/// Strip L2 header and pass remaining payload to the packet parser
pub fn parse_packet(
    data: &[u8],
    linktype: Linktype,
    target_ports: &[u16],
    omit_nets: &[CidrMatcher],
    observe_net: Option<&CidrMatcher>,
) -> Option<(u8, u8, u8, u8)> {
    let l2_offset = calculate_l2_offset(linktype, data)?;

    if data.len() < l2_offset + 20 {
        return None;
    }

    let ip_data = &data[l2_offset..];
    process_ip_payload(ip_data, target_ports, omit_nets, observe_net)
}

#[cfg(test)]
mod tests {
    use super::{safe_packet_timestamp, PpsCounter};
    use std::time::Duration;

    #[test]
    fn rejects_invalid_packet_timestamps() {
        assert_eq!(safe_packet_timestamp(-1, 0), None);
        assert_eq!(safe_packet_timestamp(1, -1), None);
        assert_eq!(safe_packet_timestamp(1, 1_000_000), None);
    }

    #[test]
    fn pps_counter_reports_finished_second_on_boundary() {
        let mut counter = PpsCounter::default();
        assert_eq!(counter.advance(100), None);
        counter.record_match();
        assert_eq!(counter.advance(100), None);
        counter.record_match();
        counter.record_match();
        assert_eq!(counter.pending(), 3);

        assert_eq!(counter.advance(101), Some(3));
        assert_eq!(counter.current_sec(), 101);
        assert_eq!(counter.pending(), 0);
    }

    #[test]
    fn pps_counter_ignores_packets_that_were_not_recorded() {
        let mut counter = PpsCounter::default();
        // Packets that fail the filters are never recorded, so the second reports 0.
        assert_eq!(counter.advance(100), None);
        assert_eq!(counter.advance(100), None);
        assert_eq!(counter.advance(101), Some(0));
    }

    #[test]
    fn pps_counter_keeps_older_timestamps_in_the_current_second() {
        let mut counter = PpsCounter::default();
        counter.advance(100);
        counter.record_match();
        counter.advance(101);
        assert_eq!(counter.advance(100), None);
        counter.record_match();
        assert_eq!(counter.current_sec(), 101);
        assert_eq!(counter.pending(), 1);
    }

    #[test]
    fn pps_counter_reports_one_value_after_a_gap() {
        let mut counter = PpsCounter::default();
        counter.advance(100);
        counter.record_match();
        assert_eq!(counter.advance(110), Some(1));
        assert_eq!(counter.current_sec(), 110);
    }

    #[test]
    fn parses_valid_packet_timestamp() {
        assert_eq!(
            safe_packet_timestamp(12, 345_678),
            Some(Duration::new(12, 345_678_000))
        );
    }
}
