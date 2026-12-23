//! The primitives of `concurrency` and `circuit_breaker`, which `--cfg loom` and `--cfg shuttle`
//! replace with instrumented ones, so that the model checkers can switch threads at each use.

#[cfg(loom)]
pub(crate) use loom::sync::Arc;
#[cfg(loom)]
pub(crate) use loom::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

#[cfg(shuttle)]
pub(crate) use shuttle::sync::Arc;
#[cfg(shuttle)]
pub(crate) use shuttle::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

#[cfg(not(any(loom, shuttle)))]
pub(crate) use std::sync::Arc;
#[cfg(not(any(loom, shuttle)))]
pub(crate) use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

#[cfg(not(any(loom, shuttle)))]
pub(crate) use parking_lot::Mutex;

/// An instrumented mutex with the interface of `parking_lot::Mutex`. That one would block the
/// only OS thread, on which the model checkers run all threads of a test.
#[cfg(any(loom, shuttle))]
pub(crate) struct Mutex<T>(model::Mutex<T>);

#[cfg(loom)]
use loom::sync as model;
#[cfg(shuttle)]
use shuttle::sync as model;

#[cfg(any(loom, shuttle))]
impl<T> Mutex<T> {
    pub(crate) fn new(value: T) -> Self {
        Self(model::Mutex::new(value))
    }

    pub(crate) fn lock(&self) -> model::MutexGuard<'_, T> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}
