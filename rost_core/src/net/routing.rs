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

    pub fn lookup(&self, addr: Ipv4Addr) -> Option<Ipv4Addr> {
        self.routes
            .iter()
            // Keep only matching routes
            .filter(|route| route.network.contains(addr))
            // Pick the most specific one (highest prefix_len)
            .max_by_key(|route| route.network.prefix_len())
            .map(|route| route.host)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn route(addr: Ipv4Addr, prefix: u8, host: Ipv4Addr) -> Route {
        Route {
            network: Ipv4Network::new(addr, prefix),
            host,
        }
    }

    #[test]
    fn test_default_route_add_replace_and_remove() {
        let mut routes = Routes::new();
        assert_eq!(routes.get_default_ipv4_route(), None);
        assert_eq!(routes.lookup(Ipv4Addr::new(8, 8, 8, 8)), None);

        let gw1 = Ipv4Addr::new(10, 0, 2, 2);
        let gw2 = Ipv4Addr::new(192, 168, 1, 1);

        routes.add_default_ipv4_route(gw1).unwrap();
        assert_eq!(routes.get_default_ipv4_route(), Some(gw1));
        assert_eq!(routes.lookup(Ipv4Addr::new(8, 8, 8, 8)), Some(gw1));

        // Adding another default route replaces the existing one
        routes.add_default_ipv4_route(gw2).unwrap();
        assert_eq!(routes.get_default_ipv4_route(), Some(gw2));
        assert_eq!(routes.routes.len(), 1);

        routes.remove_default_ipv4_route();
        assert_eq!(routes.get_default_ipv4_route(), None);
        assert_eq!(routes.lookup(Ipv4Addr::new(8, 8, 8, 8)), None);
    }

    #[test]
    fn test_lookup_longest_prefix_match() {
        let mut routes = Routes::new();
        let default_gw = Ipv4Addr::new(10, 0, 0, 1);
        let corp_gw = Ipv4Addr::new(10, 0, 0, 2);
        let subnet_gw = Ipv4Addr::new(10, 0, 0, 3);
        let host_gw = Ipv4Addr::new(10, 0, 0, 4);

        routes.add_default_ipv4_route(default_gw).unwrap();
        routes
            .add(route(Ipv4Addr::new(10, 0, 0, 0), 8, corp_gw))
            .unwrap();
        routes
            .add(route(Ipv4Addr::new(10, 20, 30, 0), 24, subnet_gw))
            .unwrap();
        routes
            .add(route(Ipv4Addr::new(10, 20, 30, 40), 32, host_gw))
            .unwrap();

        assert_eq!(routes.lookup(Ipv4Addr::new(8, 8, 8, 8)), Some(default_gw));
        assert_eq!(routes.lookup(Ipv4Addr::new(10, 1, 2, 3)), Some(corp_gw));
        assert_eq!(routes.lookup(Ipv4Addr::new(10, 20, 30, 99)), Some(subnet_gw));
        assert_eq!(routes.lookup(Ipv4Addr::new(10, 20, 30, 40)), Some(host_gw));
    }

    #[test]
    fn test_add_remove_and_capacity() {
        let mut routes = Routes::new();
        let r0 = route(Ipv4Addr::new(172, 16, 0, 0), 24, Ipv4Addr::new(10, 0, 0, 1));

        for i in 0..MAX_ROUTES {
            let r = route(
                Ipv4Addr::new(172, 16, i as u8, 0),
                24,
                Ipv4Addr::new(10, 0, 0, 1),
            );
            assert!(routes.add(r).is_ok());
        }

        // Table full
        let extra = route(
            Ipv4Addr::new(192, 168, 0, 0),
            24,
            Ipv4Addr::new(10, 0, 0, 1),
        );
        assert_eq!(routes.add(extra), Err(NetError::ResourceExhausted));
        assert_eq!(
            routes.add_default_ipv4_route(Ipv4Addr::new(10, 0, 0, 254)),
            Err(NetError::ResourceExhausted)
        );

        // Removing one frees a slot
        routes.remove(r0);
        assert_eq!(routes.lookup(Ipv4Addr::new(172, 16, 0, 5)), None);
        assert!(
            routes
                .add_default_ipv4_route(Ipv4Addr::new(10, 0, 0, 254))
                .is_ok()
        );
        assert_eq!(
            routes.get_default_ipv4_route(),
            Some(Ipv4Addr::new(10, 0, 0, 254))
        );
    }

    #[test]
    fn test_add_default_replaces_when_table_full() {
        let mut routes = Routes::new();
        routes
            .add_default_ipv4_route(Ipv4Addr::new(10, 0, 0, 1))
            .unwrap();

        for i in 1..MAX_ROUTES {
            let r = route(
                Ipv4Addr::new(172, 16, i as u8, 0),
                24,
                Ipv4Addr::new(10, 0, 0, 1),
            );
            routes.add(r).unwrap();
        }

        // Replacing the existing default route succeeds even when at MAX_ROUTES
        assert!(
            routes
                .add_default_ipv4_route(Ipv4Addr::new(10, 0, 0, 2))
                .is_ok()
        );
        assert_eq!(
            routes.get_default_ipv4_route(),
            Some(Ipv4Addr::new(10, 0, 0, 2))
        );
    }
}
