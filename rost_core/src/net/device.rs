use crate::virtio::net::frame::RxFrame;

use super::*;

pub trait NetDevice {
    type Error;

    fn mac(&self) -> MacAddr;
    fn send_frame(&mut self, frame: &[u8]) -> Result<(), Self::Error>;
    fn recv_frame(&mut self, dst: &mut RxFrame) -> bool;
    fn mtu(&self) -> usize {
        1500
    }
}
