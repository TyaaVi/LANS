//! MAC learning switch of the virtual LAN.
//!
//! Every participant runs an instance. It maps known unicast MAC addresses
//! to the peer that owns them; everything else (broadcast, multicast and
//! unknown unicast) is flooded to all peers of the network.

use std::collections::HashMap;

use crate::frame::EthernetFrame;
use crate::types::{MacAddr, NodeId};

/// Where an outbound frame should go.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Destination {
    /// Send only to this peer.
    Unicast(NodeId),
    /// Send to every peer of the virtual LAN.
    Flood,
}

#[derive(Debug, Clone)]
pub struct Switch {
    table: HashMap<MacAddr, NodeId>,
    max_entries: usize,
}

impl Switch {
    pub fn new(max_entries: usize) -> Self {
        Self {
            table: HashMap::new(),
            max_entries: max_entries.max(1),
        }
    }

    /// Learn (or refresh) the owner of a unicast source MAC.
    ///
    /// Multicast and broadcast source addresses are ignored. Once the table
    /// is full, new addresses are not learned (their traffic keeps flooding),
    /// which bounds memory without discarding already working mappings.
    pub fn learn(&mut self, mac: MacAddr, node: NodeId) {
        if !mac.is_unicast() {
            return;
        }
        if !self.table.contains_key(&mac) && self.table.len() >= self.max_entries {
            return;
        }
        self.table.insert(mac, node);
    }

    /// Route a destination MAC without learning anything.
    pub fn route(&self, dst: MacAddr) -> Destination {
        if !dst.is_unicast() {
            return Destination::Flood;
        }
        match self.table.get(&dst) {
            Some(node) => Destination::Unicast(*node),
            None => Destination::Flood,
        }
    }

    /// Learn from an inbound frame's source and decide where its destination goes.
    pub fn on_frame(&mut self, frame: &EthernetFrame, from: NodeId) -> Destination {
        self.learn(frame.src(), from);
        self.route(frame.dst())
    }

    /// Remove every MAC learned behind `node`; returns how many were removed.
    pub fn forget_node(&mut self, node: NodeId) -> usize {
        let before = self.table.len();
        self.table.retain(|_, owner| *owner != node);
        before - self.table.len()
    }

    pub fn len(&self) -> usize {
        self.table.len()
    }

    pub fn is_empty(&self) -> bool {
        self.table.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::{ETHERTYPE_ARP, ETHERTYPE_IPV4};

    fn node(byte: u8) -> NodeId {
        NodeId::from_bytes([byte; 32])
    }

    fn mac(last: u8) -> MacAddr {
        MacAddr::from_octets([0x02, 0, 0, 0, 0, last])
    }

    fn frame(dst: MacAddr, src: MacAddr, ethertype: u16) -> EthernetFrame {
        let mut raw = Vec::new();
        raw.extend_from_slice(&dst.octets());
        raw.extend_from_slice(&src.octets());
        raw.extend_from_slice(&ethertype.to_be_bytes());
        raw.extend_from_slice(&[0u8; 46]);
        EthernetFrame::parse(raw).unwrap()
    }

    #[test]
    fn learns_source_and_routes_unicast_to_owner() {
        let a = node(1);
        let mut sw = Switch::new(64);
        let arp_request = frame(MacAddr::BROADCAST, mac(1), ETHERTYPE_ARP);
        assert_eq!(sw.on_frame(&arp_request, a), Destination::Flood);
        assert_eq!(sw.route(mac(1)), Destination::Unicast(a));
        assert_eq!(sw.len(), 1);
    }

    #[test]
    fn broadcast_multicast_and_unknown_unicast_flood() {
        let sw = Switch::new(64);
        let multicast = MacAddr::from_octets([0x01, 0x00, 0x5e, 0x00, 0x00, 0xfb]);
        assert_eq!(sw.route(MacAddr::BROADCAST), Destination::Flood);
        assert_eq!(sw.route(multicast), Destination::Flood);
        assert_eq!(sw.route(mac(9)), Destination::Flood);
    }

    #[test]
    fn ignores_multicast_sources() {
        let mut sw = Switch::new(64);
        let weird = frame(mac(1), MacAddr::BROADCAST, ETHERTYPE_IPV4);
        let _ = sw.on_frame(&weird, node(1));
        assert!(sw.is_empty());
    }

    #[test]
    fn mac_moving_to_another_peer_updates_mapping() {
        let mut sw = Switch::new(64);
        sw.learn(mac(1), node(1));
        sw.learn(mac(1), node(2));
        assert_eq!(sw.route(mac(1)), Destination::Unicast(node(2)));
        assert_eq!(sw.len(), 1);
    }

    #[test]
    fn forget_node_removes_only_its_addresses() {
        let mut sw = Switch::new(64);
        sw.learn(mac(1), node(1));
        sw.learn(mac(2), node(1));
        sw.learn(mac(3), node(2));
        assert_eq!(sw.forget_node(node(1)), 2);
        assert_eq!(sw.route(mac(1)), Destination::Flood);
        assert_eq!(sw.route(mac(3)), Destination::Unicast(node(2)));
        assert_eq!(sw.len(), 1);
    }

    #[test]
    fn capacity_bounds_table_without_breaking_existing_entries() {
        let mut sw = Switch::new(2);
        sw.learn(mac(1), node(1));
        sw.learn(mac(2), node(1));
        sw.learn(mac(3), node(2));
        assert_eq!(sw.len(), 2);
        assert_eq!(sw.route(mac(3)), Destination::Flood);
        assert_eq!(sw.route(mac(1)), Destination::Unicast(node(1)));
    }
}
