use core::alloc::{GlobalAlloc, Layout};
use core::ops::Deref;
use core::ptr::null_mut;

use rost_core::alloc::Heap;
use rost_core::sync::spinlock::Mutex;

use log::info;

use crate::page;

pub struct LockedHeap<'a>(Mutex<Option<Heap<'a>>>);

impl<'a> Default for LockedHeap<'a> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'a> LockedHeap<'a> {
    pub const fn new() -> Self {
        Self(Mutex::new(None))
    }

    /// # Safety
    ///
    /// The kernel gurantees the addresses are correct
    pub fn init() {
        let mut heap = Heap::new(page::allocator());
        heap.init().expect("Failed to initiate kernel heap slabs");
        *ALLOCATOR.0.lock().unwrap() = Some(heap);
    }
}

impl<'a> Deref for LockedHeap<'a> {
    type Target = Mutex<Option<Heap<'a>>>;

    fn deref(&self) -> &Mutex<Option<Heap<'a>>> {
        &self.0
    }
}

unsafe impl<'a> GlobalAlloc for LockedHeap<'a> {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        crate::interrupt::free(|| {
            if let Some(ref mut heap) = *self.0.lock().unwrap() {
                match heap.allocate(layout) {
                    Ok(ptr) => return ptr,
                    Err(_) => return null_mut(),
                }
            }
            null_mut()
        })
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        crate::interrupt::free(|| {
            if let Some(ref mut heap) = *self.0.lock().unwrap() {
                heap.deallocate(ptr, layout);
            }
        })
    }
}

pub fn init() {
    info!("Initiating allocator.",);
    LockedHeap::init();
}

#[global_allocator]
pub static ALLOCATOR: LockedHeap = LockedHeap::new();
