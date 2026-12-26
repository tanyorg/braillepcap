// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Fuminori -Tany- Tanizaki

use super::BatchUpdate;
use std::{
    sync::mpsc::{Receiver, TryRecvError},
    thread,
};

/// Outcome of the capture thread: `Ok` for a normal end, `Err` with the reason otherwise
pub type CaptureResult = Result<(), String>;

/// State of the capture thread as shown in the UI
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CaptureState {
    Running,
    /// The input ended normally, for example at the end of a PCAP file
    Finished,
    /// The capture thread stopped because of an error or a panic
    Failed(String),
}

impl CaptureState {
    /// Converts the result of joining the capture thread into a UI state
    pub fn from_join(result: thread::Result<CaptureResult>) -> Self {
        match result {
            Ok(Ok(())) => Self::Finished,
            Ok(Err(message)) => Self::Failed(message),
            Err(_) => Self::Failed("capture thread panicked".to_string()),
        }
    }
}

/// Fetches the next update without blocking.
/// Sets `closed` once the capture thread has dropped its sender. Queued updates are
/// always delivered first, so a closed channel is only reported after it is drained.
pub fn try_next_update(rx: &Receiver<BatchUpdate>, closed: &mut bool) -> Option<BatchUpdate> {
    match rx.try_recv() {
        Ok(update) => Some(update),
        Err(TryRecvError::Empty) => None,
        Err(TryRecvError::Disconnected) => {
            *closed = true;
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{try_next_update, CaptureResult, CaptureState};
    use crate::packet::BatchUpdate;
    use std::{sync::mpsc, thread};

    fn update(count: usize) -> BatchUpdate {
        BatchUpdate {
            dots: Vec::new(),
            count,
            pps_stat: None,
            last_pcap_sec: None,
        }
    }

    #[test]
    fn empty_open_channel_is_not_reported_as_closed() {
        let (_tx, rx) = mpsc::sync_channel::<BatchUpdate>(4);
        let mut closed = false;
        assert!(try_next_update(&rx, &mut closed).is_none());
        assert!(!closed);
    }

    #[test]
    fn queued_updates_are_delivered_before_closure_is_reported() {
        let (tx, rx) = mpsc::sync_channel::<BatchUpdate>(4);
        tx.send(update(7)).unwrap();
        drop(tx);

        let mut closed = false;
        let first = try_next_update(&rx, &mut closed);
        assert_eq!(first.map(|u| u.count), Some(7));
        assert!(!closed);

        assert!(try_next_update(&rx, &mut closed).is_none());
        assert!(closed);
    }

    #[test]
    fn from_join_maps_a_normal_end_to_finished() {
        let result = thread::spawn(|| -> CaptureResult { Ok(()) }).join();
        assert_eq!(CaptureState::from_join(result), CaptureState::Finished);
    }

    #[test]
    fn from_join_keeps_the_error_message() {
        let result =
            thread::spawn(|| -> CaptureResult { Err("device is down".to_string()) }).join();
        assert_eq!(
            CaptureState::from_join(result),
            CaptureState::Failed("device is down".to_string())
        );
    }

    #[test]
    fn from_join_reports_a_panic() {
        let result: thread::Result<CaptureResult> = Err(Box::new("boom"));
        assert_eq!(
            CaptureState::from_join(result),
            CaptureState::Failed("capture thread panicked".to_string())
        );
    }
}
