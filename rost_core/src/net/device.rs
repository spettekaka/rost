use crate::virtio::net::{frame::RxFrame, proto::NetError};

use super::*;

pub trait NetDevice {
    fn mac(&self) -> MacAddr;
    fn send_frame(&mut self, frame: &[u8]) -> Result<(), NetError>;
    fn recv_frame(&mut self, dst: &mut RxFrame) -> bool;
    fn mtu(&self) -> usize {
        1500
    }
}
