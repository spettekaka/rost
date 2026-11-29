use rost_core::{
    sync::spinlock::Mutex,
    virtio::net::{VirtIONet, frame::RxFrame},
};

use crate::plic::{self, InterruptId};

static VIRTIO_DEV: Mutex<Option<VirtIONet>> = Mutex::new(None);

pub fn init(irq: InterruptId, dev: VirtIONet) {
    crate::interrupt::free(|| {
        VIRTIO_DEV.with_lock(|d| {
            *d = Some(dev);
        })
    });

    plic::enable_irq(irq, handle_net_interrupt);
}

pub fn send_frame(frame: &[u8]) {
    crate::interrupt::free(|| {
        VIRTIO_DEV.with_lock(|dev| {
            let dev = dev.as_mut().expect("VirtIONet not initialized");
            let _ = dev.send_frame(frame);
        });
    });
}

pub fn try_recv(dst: &mut RxFrame) -> bool {
    crate::interrupt::free(|| {
        VIRTIO_DEV.with_lock(|dev| {
            let dev = dev.as_mut().expect("VirtIONet not initialized");
            dev.frame(dst)
        })
    })
}

pub fn handle_net_interrupt() {
    crate::interrupt::free(|| {
        VIRTIO_DEV.with_lock(|dev| {
            let dev = dev.as_mut().expect("VirtIONet not initialized");
            let _ = dev.recv_frame();
        });
    });
}
