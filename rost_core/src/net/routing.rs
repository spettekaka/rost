extern crate alloc;

use alloc::vec::Vec;
use core::net::Ipv4Addr;

use super::*;

pub const MAX_ROUTES: usize = 16;

const IPV4_DEFAULT_ROUTE: Ipv4Network = Ipv4Network {
    addr: Ipv4Addr::new(0, 0, 0, 0),
    prefix: 0,
};

#[derive(Eq, PartialEq)]
pub struct Route {
    network: Ipv4Network,
    host: Ipv4Addr,
}

impl Route {
    pub fn new_ipv4_default_gw(gateway: Ipv4Addr) -> Route {
        Route {
            network: IPV4_DEFAULT_ROUTE,
            host: gateway,
        }
    }
}

pub struct Routes {
    routes: Vec<Route>,
}

impl Routes {
    pub fn new() -> Self {
        Self {
            routes: Vec::with_capacity(MAX_ROUTES),
        }
    }

    pub fn add(&mut self, route: Route) -> Result<(), NetError> {
        if self.routes.len() >= MAX_ROUTES {
            return Err(NetError::ResourceExhausted);
        }

        self.routes.push(route);
        Ok(())
    }

    pub fn remove(&mut self, route: Route) {
        self.routes.retain(|r| r != &route);
    }

    pub fn get_default_ipv4_route(&self) -> Option<Ipv4Addr> {
        self.routes
            .iter()
            .find(|route| route.network == IPV4_DEFAULT_ROUTE)
            .map(|r| r.host)
    }

    pub fn remove_default_ipv4_route(&mut self) {
        self.routes.retain(|r| r.network != IPV4_DEFAULT_ROUTE);
    }

    pub fn add_default_ipv4_route(&mut self, gateway: Ipv4Addr) -> Result<(), NetError> {
        self.remove_default_ipv4_route();

        if self.routes.len() >= MAX_ROUTES {
            return Err(NetError::ResourceExhausted);
        }

        self.routes.push(Route::new_ipv4_default_gw(gateway));
        Ok(())
    }

    pub fn lookup(&mut self, addr: Ipv4Addr) -> Option<Ipv4Addr> {
        self.routes
            .iter()
            // Keep only matching routes
            .filter(|route| route.network.contains(addr))
            // Pick the most specific one (highest prefix_len)
            .max_by_key(|route| route.network.prefix_len())
            .map(|route| route.host)
    }
}
