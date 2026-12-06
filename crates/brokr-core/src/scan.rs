//! Scan engine: configuration, the shared context every check runs against, the connection
//! budget and rate limiter, and the cached observations several checks share.
//!
//! Safety properties enforced here rather than in individual checks:
