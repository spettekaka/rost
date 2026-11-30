use rost_core::virtio::{self, rng};

use crate::{dma::KernelDma, net, plic::InterruptId, random};

pub fn init() {
    // Probe virtio
    virtio::init();
    // Init devices
    let mut kernel_dma = KernelDma;

    init_rng(&mut kernel_dma);
    init_net(&mut kernel_dma);
}

fn init_rng(dma: &mut KernelDma) {
    let (irq, mmio) = virtio::take_transport(virtio::VirtIODeviceType::EntropySource)
        .expect("Failed to get rng_device");
    let mut rng_device = rng::VirtIORng::new(mmio);
    rng_device.init(dma);
    // If randomness fails to init, panic
    random::init(InterruptId::from(irq), rng_device);
}

fn init_net(dma: &mut KernelDma) {
    let (irq, mmio) = virtio::take_transport(virtio::VirtIODeviceType::NetworkCard)
        .expect("Failed to get network device");
    let mut net_device = virtio::net::VirtIONet::new(mmio);
    net_device
        .init(dma)
        .expect("Failed ot init VirtIO net device");
    net_device.print_mac();
    net::init(InterruptId::from(irq), net_device);
}
