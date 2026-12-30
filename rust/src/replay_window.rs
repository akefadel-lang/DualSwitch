//! Exact bounded replay window for Block240 monotonic sequence numbers.

use std::sync::Mutex;

#[derive(Debug)]
struct ReplayState {
    slots: Vec<u64>,
    mask: u64,
    highest: u64,
}

impl ReplayState {
    fn commit(&mut self, sequence: u64) -> bool {
        if sequence == 0 {
            return true;
        }
        if self.highest != 0
            && sequence <= self.highest
            && self.highest - sequence >= self.slots.len() as u64
        {
            return true;
        }
        let slot = (sequence & self.mask) as usize;
        if self.slots[slot] == sequence {
            return true;
        }
        self.slots[slot] = sequence;
        if sequence > self.highest {
            self.highest = sequence;
        }
        false
    }
}

#[derive(Debug)]
pub struct ReplayWindow {
    state: Mutex<ReplayState>,
}

impl ReplayWindow {
    pub fn new(size: usize) -> Self {
        assert!(size >= 64 && size.is_power_of_two());
        Self {
            state: Mutex::new(ReplayState {
                slots: vec![0; size],
                mask: (size - 1) as u64,
                highest: 0,
            }),
        }
    }

    /// Thread-safe: true means replay/stale.
    pub fn commit(&self, sequence: u64) -> bool {
        self.state
            .lock()
            .expect("replay-window mutex poisoned")
            .commit(sequence)
    }

    /// Lock-free fast path when the receiver is permanently owned by one worker.
    pub fn commit_owned(&mut self, sequence: u64) -> bool {
        self.state
            .get_mut()
            .expect("replay-window mutex poisoned")
            .commit(sequence)
    }
}

#[cfg(test)]
mod tests {
    use super::ReplayWindow;
    use std::sync::Arc;
    use std::thread;

    #[test]
    fn bounded_exact_semantics() {
        let mut w = ReplayWindow::new(64);
        assert!(!w.commit_owned(1));
        assert!(w.commit_owned(1));
        assert!(!w.commit_owned(3));
        assert!(!w.commit_owned(2));
        assert!(!w.commit_owned(100));
        assert!(w.commit_owned(36));
        assert!(!w.commit_owned(37));
    }

    #[test]
    fn one_race_winner() {
        let w = Arc::new(ReplayWindow::new(4096));
        let mut threads = Vec::new();
        for _ in 0..16 {
            let cloned = Arc::clone(&w);
            threads.push(thread::spawn(move || !cloned.commit(777)));
        }
        let winners = threads
            .into_iter()
            .map(|t| t.join().unwrap())
            .filter(|&won| won)
            .count();
        assert_eq!(winners, 1);
    }
}
