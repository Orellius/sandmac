//! Protocol errors for `sandmac-proto`.

use std::io;

use thiserror::Error;

/// Errors produced while framing or decoding host-guest `VSock` messages.
#[derive(Debug, Error)]
pub enum ProtoError {
    /// Underlying I/O error on the stream.
    #[error("protocol i/o error: {0}")]
    Io(#[from] io::Error),

    /// JSON serialization or deserialization failed.
    #[error("protocol json error: {0}")]
    Json(#[from] serde_json::Error),

    /// Incoming frame exceeded the configured maximum payload size.
    #[error("frame length {len} exceeds limit of {max} bytes")]
    FrameTooLarge { len: usize, max: usize },

    /// Stream closed cleanly before a complete frame was read.
    #[error("unexpected end of stream")]
    Eof,
}
