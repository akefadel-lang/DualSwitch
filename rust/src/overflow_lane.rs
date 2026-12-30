//! Fixed-capacity per-worker overflow lane for DualSwitch pipeline stages.
//!
//! The ring carries only 64-byte descriptors that reference packet bytes in an
//! external buffer pool.  It does not modify the DualSwitch wire format or any
//! cryptographic computation.  The hot path is allocation-free after `new()`.
//! One producer and one consumer are permitted per lane.

use core::cell::UnsafeCell;
use core::mem::MaybeUninit;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, AtomicUsize, Ordering};

pub const WATERMARK_SCALE: u32 = 10_000;

#[repr(C, align(64))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PipelineDescriptor {
    pub buffer_id: u64,
    pub sequence: u64,
    pub arrival_ns: u64,
    pub deadline_ns: u64,
    pub offset: u32,
    pub length: u32,
    pub session_shard: u32,
    pub stage: u32,
    pub reserved: [u64; 2],
}

const _: () = assert!(core::mem::size_of::<PipelineDescriptor>() == 64);

#[repr(align(64))]
struct CachePadded<T>(T);

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OverflowState {
    Normal = 0,
    Buffering = 1,
    Throttled = 2,
    Shedding = 3,
    Closed = 4,
}

impl OverflowState {
    fn from_u8(value: u8) -> Self {
        match value {
            0 => Self::Normal,
            1 => Self::Buffering,
            2 => Self::Throttled,
            3 => Self::Shedding,
            _ => Self::Closed,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PushError {
    FullItems,
    FullBytes,
    ItemTooLarge,
    Expired,
    Closed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OverflowConfigError {
    CapacityNotPowerOfTwo,
    MaxBytesZero,
    InvalidWatermarks,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OverflowStats {
    pub pushed: u64,
    pub popped: u64,
    pub dropped: u64,
    pub pending_items: u64,
    pub pending_bytes: u64,
    pub max_items_seen: u64,
    pub max_bytes_seen: u64,
    pub state: OverflowState,
}

impl Default for OverflowState {
    fn default() -> Self {
        Self::Normal
    }
}

pub struct OverflowLane {
    head: CachePadded<AtomicUsize>,
    tail: CachePadded<AtomicUsize>,
    used_bytes: CachePadded<AtomicU64>,
    state: CachePadded<AtomicU8>,
    closed: CachePadded<AtomicBool>,
    slots: Box<[UnsafeCell<MaybeUninit<PipelineDescriptor>>]>,
    capacity: usize,
    mask: usize,
    max_bytes: u64,
    buffering_wm: u32,
    low_wm: u32,
    high_wm: u32,
    shedding_wm: u32,
    pushed: AtomicU64,
    popped: AtomicU64,
    dropped: AtomicU64,
    max_items_seen: AtomicU64,
    max_bytes_seen: AtomicU64,
}

// Safety: the API has an explicit SPSC contract.  A single producer writes a
// slot before publishing head with Release; a single consumer reads it only
// after acquiring head.  The consumer publishes tail before a slot can be
// reused.  No two threads concurrently mutate the same slot.
unsafe impl Send for OverflowLane {}
unsafe impl Sync for OverflowLane {}

impl OverflowLane {
    pub fn new(
        capacity: usize,
        max_bytes: u64,
        buffering_wm: u32,
        low_wm: u32,
        high_wm: u32,
        shedding_wm: u32,
    ) -> Result<Self, OverflowConfigError> {
        if capacity < 2 || !capacity.is_power_of_two() {
            return Err(OverflowConfigError::CapacityNotPowerOfTwo);
        }
        if max_bytes == 0 {
            return Err(OverflowConfigError::MaxBytesZero);
        }
        if buffering_wm == 0
            || !(buffering_wm < low_wm
                && low_wm < high_wm
                && high_wm < shedding_wm
                && shedding_wm <= WATERMARK_SCALE)
        {
            return Err(OverflowConfigError::InvalidWatermarks);
        }

        let mut slots = Vec::with_capacity(capacity);
        for _ in 0..capacity {
            slots.push(UnsafeCell::new(MaybeUninit::uninit()));
        }

        Ok(Self {
            head: CachePadded(AtomicUsize::new(0)),
            tail: CachePadded(AtomicUsize::new(0)),
            used_bytes: CachePadded(AtomicU64::new(0)),
            state: CachePadded(AtomicU8::new(OverflowState::Normal as u8)),
            closed: CachePadded(AtomicBool::new(false)),
            slots: slots.into_boxed_slice(),
            capacity,
            mask: capacity - 1,
            max_bytes,
            buffering_wm,
            low_wm,
            high_wm,
            shedding_wm,
            pushed: AtomicU64::new(0),
            popped: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
            max_items_seen: AtomicU64::new(0),
            max_bytes_seen: AtomicU64::new(0),
        })
    }

    pub fn close(&self) {
        self.closed.0.store(true, Ordering::Release);
        self.state.0.store(OverflowState::Closed as u8, Ordering::Relaxed);
    }

    /// Pushes one descriptor. Exactly one thread may call `try_push` for a lane.
    pub fn try_push(&self, descriptor: PipelineDescriptor, now_ns: u64) -> Result<(), PushError> {
        if self.closed.0.load(Ordering::Acquire) {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return Err(PushError::Closed);
        }
        if descriptor.length == 0 || descriptor.length as u64 > self.max_bytes {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return Err(PushError::ItemTooLarge);
        }
        if descriptor.deadline_ns != 0 && now_ns >= descriptor.deadline_ns {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return Err(PushError::Expired);
        }

        let head = self.head.0.load(Ordering::Relaxed);
        let tail = self.tail.0.load(Ordering::Acquire);
        let items = head.wrapping_sub(tail);
        if items >= self.capacity {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            self.refresh_state(items, self.used_bytes.0.load(Ordering::Relaxed));
            return Err(PushError::FullItems);
        }
        let bytes = self.used_bytes.0.load(Ordering::Acquire);
        if bytes + descriptor.length as u64 > self.max_bytes {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            self.refresh_state(items, bytes);
            return Err(PushError::FullBytes);
        }

        // Safety: only the producer writes this unpublished slot.
        unsafe {
            (*self.slots[head & self.mask].get()).write(descriptor);
        }
        self.used_bytes
            .0
            .fetch_add(descriptor.length as u64, Ordering::Release);
        self.head.0.store(head.wrapping_add(1), Ordering::Release);
        self.pushed.fetch_add(1, Ordering::Relaxed);
        self.max_items_seen.fetch_max((items + 1) as u64, Ordering::Relaxed);
        self.max_bytes_seen
            .fetch_max(bytes + descriptor.length as u64, Ordering::Relaxed);
        self.refresh_state(items + 1, bytes + descriptor.length as u64);
        Ok(())
    }

    /// Pops one descriptor. Exactly one thread may call `try_pop` for a lane.
    pub fn try_pop(&self) -> Option<PipelineDescriptor> {
        let tail = self.tail.0.load(Ordering::Relaxed);
        let head = self.head.0.load(Ordering::Acquire);
        if tail == head {
            return None;
        }
        // Safety: acquiring head guarantees the producer initialized this slot;
        // only the single consumer reads it before publishing the new tail.
        let descriptor = unsafe { (*self.slots[tail & self.mask].get()).assume_init_read() };
        self.tail.0.store(tail.wrapping_add(1), Ordering::Release);
        let previous = self
            .used_bytes
            .0
            .fetch_sub(descriptor.length as u64, Ordering::AcqRel);
        self.popped.fetch_add(1, Ordering::Relaxed);
        self.refresh_state(
            head.wrapping_sub(tail.wrapping_add(1)),
            previous - descriptor.length as u64,
        );
        Some(descriptor)
    }

    pub fn pending_items(&self) -> usize {
        self.head
            .0
            .load(Ordering::Acquire)
            .wrapping_sub(self.tail.0.load(Ordering::Acquire))
    }

    pub fn pending_bytes(&self) -> u64 {
        self.used_bytes.0.load(Ordering::Acquire)
    }

    pub fn state(&self) -> OverflowState {
        OverflowState::from_u8(self.state.0.load(Ordering::Relaxed))
    }

    pub fn stats(&self) -> OverflowStats {
        OverflowStats {
            pushed: self.pushed.load(Ordering::Relaxed),
            popped: self.popped.load(Ordering::Relaxed),
            dropped: self.dropped.load(Ordering::Relaxed),
            pending_items: self.pending_items() as u64,
            pending_bytes: self.pending_bytes(),
            max_items_seen: self.max_items_seen.load(Ordering::Relaxed),
            max_bytes_seen: self.max_bytes_seen.load(Ordering::Relaxed),
            state: self.state(),
        }
    }

    /// Control-plane hint; the ring itself never sleeps or allocates.
    pub fn backoff_hint_ns(&self, max_backoff_ns: u64) -> u64 {
        if max_backoff_ns == 0 {
            return 0;
        }
        match self.state() {
            OverflowState::Normal | OverflowState::Buffering => return 0,
            _ => {}
        }
        let fill = self.fill_basis_points(self.pending_items(), self.pending_bytes());
        if fill <= self.low_wm {
            return 0;
        }
        let span = WATERMARK_SCALE - self.low_wm;
        max_backoff_ns * (fill - self.low_wm) as u64 / span as u64
    }

    fn fill_basis_points(&self, items: usize, bytes: u64) -> u32 {
        let item_bp = items as u64 * WATERMARK_SCALE as u64 / self.capacity as u64;
        let byte_bp = bytes * WATERMARK_SCALE as u64 / self.max_bytes;
        item_bp.max(byte_bp).min(WATERMARK_SCALE as u64) as u32
    }

    fn refresh_state(&self, items: usize, bytes: u64) {
        if self.closed.0.load(Ordering::Relaxed) {
            self.state.0.store(OverflowState::Closed as u8, Ordering::Relaxed);
            return;
        }
        let fill = self.fill_basis_points(items, bytes);
        let old = self.state();
        let next = if matches!(old, OverflowState::Throttled | OverflowState::Shedding)
            && fill > self.low_wm
        {
            if fill >= self.shedding_wm {
                OverflowState::Shedding
            } else {
                OverflowState::Throttled
            }
        } else if fill >= self.shedding_wm {
            OverflowState::Shedding
        } else if fill >= self.high_wm {
            OverflowState::Throttled
        } else if fill >= self.buffering_wm {
            OverflowState::Buffering
        } else {
            OverflowState::Normal
        };
        self.state.0.store(next as u8, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::hint::spin_loop;
    use std::sync::Arc;
    use std::thread;

    fn descriptor(sequence: u64, length: u32) -> PipelineDescriptor {
        PipelineDescriptor {
            sequence,
            length,
            session_shard: 7,
            stage: 2,
            ..PipelineDescriptor::default()
        }
    }

    #[test]
    fn capacity_bytes_fifo_and_hysteresis() {
        let lane = OverflowLane::new(8, 8 * 338, 5000, 5500, 7500, 9000).unwrap();
        for i in 0..7 {
            lane.try_push(descriptor(i, 338), 0).unwrap();
        }
        assert_eq!(lane.state(), OverflowState::Throttled);
        for i in 0..7 {
            assert_eq!(lane.try_pop().unwrap().sequence, i);
        }
        assert_eq!(lane.pending_items(), 0);
        assert_eq!(lane.pending_bytes(), 0);
        assert_eq!(lane.state(), OverflowState::Normal);
    }

    #[test]
    fn expiry_and_close_are_fail_closed() {
        let lane = OverflowLane::new(4, 4096, 5000, 5500, 8000, 9500).unwrap();
        let mut item = descriptor(1, 338);
        item.deadline_ns = 10;
        assert_eq!(lane.try_push(item, 10), Err(PushError::Expired));
        lane.close();
        item.deadline_ns = 0;
        assert_eq!(lane.try_push(item, 10), Err(PushError::Closed));
    }

    #[test]
    fn spsc_concurrency_preserves_every_sequence() {
        let lane = Arc::new(OverflowLane::new(1024, 1024 * 338, 5000, 5500, 8000, 9500).unwrap());
        let count = 300_000u64;
        let producer_lane = Arc::clone(&lane);
        let producer = thread::spawn(move || {
            for sequence in 0..count {
                let item = descriptor(sequence, 338);
                while producer_lane.try_push(item, 0).is_err() {
                    spin_loop();
                    thread::yield_now();
                }
            }
        });
        let consumer_lane = Arc::clone(&lane);
        let consumer = thread::spawn(move || {
            for expected in 0..count {
                loop {
                    if let Some(item) = consumer_lane.try_pop() {
                        assert_eq!(item.sequence, expected);
                        break;
                    }
                    spin_loop();
                    thread::yield_now();
                }
            }
        });
        producer.join().unwrap();
        consumer.join().unwrap();
        let stats = lane.stats();
        assert_eq!(stats.pushed, count);
        assert_eq!(stats.popped, count);
        assert_eq!(stats.pending_items, 0);
    }
}
