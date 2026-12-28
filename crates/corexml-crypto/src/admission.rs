//! Bounded concurrent XML security admission gate mirroring CoreXml's concurrency guard.

use std::sync::atomic::{AtomicUsize, Ordering};

use crate::error::{XmlSecurityError, XmlSecurityFailureKind};

/// Bounded lock-free admission gate capping concurrent XML cryptographic operations.
#[derive(Debug)]
pub struct XmlSecurityAdmissionGate {
    max_concurrency: usize,
    in_flight: AtomicUsize,
}

/// RAII permit releasing one slot in [`XmlSecurityAdmissionGate`] on drop.
#[derive(Debug)]
pub struct XmlSecurityAdmissionPermit<'a> {
    gate: &'a XmlSecurityAdmissionGate,
}

impl XmlSecurityAdmissionGate {
    /// Creates an admission gate allowing at most `max_concurrency` concurrent operations.
    pub fn new(max_concurrency: usize) -> Result<Self, XmlSecurityError> {
        if max_concurrency == 0 {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::LimitExceeded,
                "CXML_SEC_INVALID_LIMIT",
            ));
        }
        Ok(Self {
            max_concurrency,
            in_flight: AtomicUsize::new(0),
        })
    }

    /// Attempts to acquire one concurrency slot without blocking, failing closed if saturated.
    pub fn try_acquire(&self) -> Result<XmlSecurityAdmissionPermit<'_>, XmlSecurityError> {
        let mut current = self.in_flight.load(Ordering::Acquire);
        loop {
            if current >= self.max_concurrency {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::ConcurrencyLimitExceeded,
                    "CXML_SEC_CONCURRENCY_LIMIT",
                ));
            }
            match self.in_flight.compare_exchange_weak(
                current,
                current.saturating_add(1),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(XmlSecurityAdmissionPermit { gate: self }),
                Err(actual) => current = actual,
            }
        }
    }

    /// Returns the number of operations currently holding a permit.
    #[must_use]
    pub fn in_flight(&self) -> usize {
        self.in_flight.load(Ordering::Acquire)
    }

    /// Returns the configured maximum concurrency limit.
    #[must_use]
    pub const fn max_concurrency(&self) -> usize {
        self.max_concurrency
    }
}

impl Drop for XmlSecurityAdmissionPermit<'_> {
    fn drop(&mut self) {
        let _ = self.gate.in_flight.fetch_sub(1, Ordering::Release);
    }
}
