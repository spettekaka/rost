use core::ptr::NonNull;

use crate::page;

use rost_core::dma::{DmaAllocator, DmaBuffer};

pub struct KernelDma;

impl DmaAllocator for KernelDma {
    fn alloc_pages(&mut self, pages: usize) -> Option<DmaBuffer> {
        let ptr = page::alloc(pages);
        let virt = NonNull::new(ptr)?;
        Some(DmaBuffer {
            virt,
            phys: ptr as u64,
            len: pages,
        })
    }

    fn dealloc_pages(&mut self, buffer: DmaBuffer) {
        page::dealloc(buffer.virt.as_ptr(), buffer.len);
    }
}
