//! The memory that a call of a reader holds: a global allocator that counts for each thread.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

thread_local! {
    /// The bytes that this thread holds since the count began. Below zero when it freed more.
    static HELD: Cell<isize> = const { Cell::new(0) };
    /// The most bytes that this thread may hold. Zero when nothing is counted.
    static LIMIT: Cell<isize> = const { Cell::new(0) };
}

/// Counts the memory of this thread until it is dropped, also when the reader panics.
pub(crate) struct Count;

impl Count {
    /// `limit` is in bytes.
    pub(crate) fn start(limit: usize) -> Self {
        HELD.set(0);
        LIMIT.set(isize::try_from(limit).unwrap_or(isize::MAX));
        Self
    }
}

impl Drop for Count {
    fn drop(&mut self) {
        LIMIT.set(0);
    }
}

/// Adds to the count of this thread, and ends the program over the limit.
fn count(bytes: isize) {
    // A thread that is about to end has no count any more.
    let over = LIMIT.try_with(|limit| {
        HELD.with(|held| {
            held.set(held.get().saturating_add(bytes));
            limit.get() > 0 && bytes > 0 && held.get() > limit.get()
        })
    });
    if over == Ok(true) {
        // The report needs memory of its own.
        LIMIT.set(0);
        crate::limits::end("held too much memory");
    }
}

fn size(bytes: usize) -> isize {
    isize::try_from(bytes).unwrap_or(isize::MAX)
}

struct Counting;

#[global_allocator]
static ALLOCATOR: Counting = Counting;

// SAFETY: every call goes to the allocator of the system with the same arguments. The count uses
// thread-local cells without a destructor, so it allocates nothing.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        count(size(layout.size()));
        // SAFETY: the caller keeps the contract of `alloc`.
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        count(size(layout.size()));
        // SAFETY: the caller keeps the contract of `alloc_zeroed`.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, memory: *mut u8, layout: Layout, new: usize) -> *mut u8 {
        count(size(new) - size(layout.size()));
        // SAFETY: the caller keeps the contract of `realloc`.
        unsafe { System.realloc(memory, layout, new) }
    }

    unsafe fn dealloc(&self, memory: *mut u8, layout: Layout) {
        count(-size(layout.size()));
        // SAFETY: the caller keeps the contract of `dealloc`.
        unsafe { System.dealloc(memory, layout) }
    }
}
