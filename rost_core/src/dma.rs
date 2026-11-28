use core::ptr::NonNull;

pub struct DmaBuffer {
    pub virt: NonNull<u8>,
    pub phys: u64,

    /// Pages
    pub len: usize,
}

/// SAFETY: The buffer is excluseviely owned
unsafe impl Send for DmaBuffer {}

pub trait DmaAllocator {
    fn alloc_pages(&mut self, pages: usize) -> Option<DmaBuffer>;

    fn dealloc_pages(&mut self, buffer: DmaBuffer);
}
