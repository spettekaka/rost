use core::ptr::NonNull;

use crate::consts::PAGE_SIZE;

pub struct DmaBuffer {
    pub virt: NonNull<u8>,
    pub phys: u64,

    /// Pages
    pub len: usize,
}

impl DmaBuffer {
    /// Ensure DMA region is zeroed
    pub fn zeroize(&mut self) {
        unsafe { self.virt.as_ptr().write_bytes(0, self.len * PAGE_SIZE) }
    }
}

/// SAFETY: The buffer is excluseviely owned
unsafe impl Send for DmaBuffer {}

pub trait DmaAllocator {
    fn alloc_pages(&mut self, pages: usize) -> Option<DmaBuffer>;

    fn dealloc_pages(&mut self, buffer: DmaBuffer);
}
