use doublepulse::{OverflowLane, PipelineDescriptor};
use std::hint::spin_loop;
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant};

fn descriptor(sequence: u64) -> PipelineDescriptor {
    PipelineDescriptor {
        sequence,
        length: 338,
        ..PipelineDescriptor::default()
    }
}

/// Bounded exponential backoff for the try_push/try_pop retry loop.
///
/// The original benchmark called spin_loop() + thread::yield_now() on
/// every single failed attempt, unconditionally. That's fine for one lane
/// pair alone on the machine, but this benchmark runs many pairs
/// concurrently: once there are more runnable spinners than physical
/// cores, every yield_now() just hands the core to another thread that is
/// also about to yield, and real time goes to context-switching between
/// busy-waiters instead of the counterpart actually making progress. A
/// short sleep once a wait has gone on for a while gives the scheduler
/// room to run the thread this one is actually waiting on.
struct Backoff {
    spins: u32,
}

impl Backoff {
    fn new() -> Self {
        Self { spins: 0 }
    }

    fn wait(&mut self) {
        if self.spins < 32 {
            for _ in 0..8 {
                spin_loop();
            }
        } else if self.spins < 128 {
            thread::yield_now();
        } else {
            thread::sleep(Duration::from_micros(1));
        }
        self.spins = self.spins.saturating_add(1);
    }
}

fn run(lanes: usize, total_ops: u64) {
    let per_lane = total_ops / lanes as u64;
    let barrier = Arc::new(Barrier::new(lanes * 2 + 1));
    let mut handles = Vec::with_capacity(lanes * 2);
    for _ in 0..lanes {
        let lane = Arc::new(OverflowLane::new(4096, 4096 * 338, 5000, 5500, 8000, 9500).unwrap());
        let producer_lane = Arc::clone(&lane);
        let producer_barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            producer_barrier.wait();
            let mut backoff = Backoff::new();
            for sequence in 0..per_lane {
                let item = descriptor(sequence);
                backoff.spins = 0;
                while producer_lane.try_push(item, 0).is_err() {
                    backoff.wait();
                }
            }
        }));
        let consumer_lane = Arc::clone(&lane);
        let consumer_barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            consumer_barrier.wait();
            let mut backoff = Backoff::new();
            let mut done = 0;
            while done < per_lane {
                if consumer_lane.try_pop().is_some() {
                    done += 1;
                    backoff.spins = 0;
                } else {
                    backoff.wait();
                }
            }
        }));
    }
    barrier.wait();
    let start = Instant::now();
    for handle in handles {
        handle.join().unwrap();
    }
    let elapsed = start.elapsed().as_secs_f64();
    let operations = lanes as f64 * per_lane as f64;
    println!(
        "lanes={:<3} producer+consumer_threads={:<4} ops/s={:<12.0} ns/op={:.2}",
        lanes,
        lanes * 2,
        operations / elapsed,
        elapsed * 1e9 / operations
    );
}

fn main() {
    // Total work held roughly constant across the sweep (rather than
    // growing with lane count) so the higher lane counts finish in
    // reasonable time on small machines while still exercising every
    // configuration -- same approach as the Go overflow-lane benchmark.
    for lanes in [1, 2, 4, 8, 16, 32, 56] {
        run(lanes, 8_000_000);
    }
}
