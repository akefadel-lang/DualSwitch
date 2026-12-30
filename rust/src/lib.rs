//! Standalone DualSwitch v6 fixed-packet transport.

pub mod packet;
pub mod crypto;
pub mod fast_verify;
pub mod handshake;
pub mod engine;
pub mod block240;
pub mod overflow_lane;
pub mod nonce_set;

pub use packet::{build_doublepulse, DpPacket, VERSION, ALGO_SUITE, PACKET_LEN};
pub use crypto::{verify_hmac_a, verify_hmac_b, dp_monitor_process, DpResult};
pub use fast_verify::{FastVerifier, VerifyOutcome};
pub use handshake::{perform_handshake, HandshakeError, HandshakeInitiator, HandshakeKeys};
pub use engine::{Engine, derive_encryption_key, VerifyResult};
pub use block240::{Block240Receiver, Block240Sender, Block240SessionConfig, Block240ReceiveResult, Block240ReceiveStatus, BLOCK240_PAYLOAD_LEN};
pub use nonce_set::NonceSet;

pub use overflow_lane::{OverflowLane, OverflowState, OverflowStats, PipelineDescriptor, PushError};

pub mod replay_window;
