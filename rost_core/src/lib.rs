#![cfg_attr(not(test), no_std)]
#![feature(binary_heap_pop_if)]
#![feature(const_slice_make_iter)]
#![feature(const_trait_impl)]

pub mod alloc;
pub mod arch;
pub mod atomic_bitmap;
pub mod consts;
pub mod dma;
pub mod net;
pub mod rand;
pub mod random;
pub mod slab;
pub mod sync;
pub mod timer;
pub mod virtio;
