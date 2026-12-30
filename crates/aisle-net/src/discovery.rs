//! Endpoint configuration, relay/discovery policy, and out-of-band tickets.
//!
//! Security and privacy baseline (network.md §6, PRD 验收 1):
//! - Default preset is `presets::Minimal` and `RelayMode::Disabled` unless
//!   custom relay URLs are given (`RelayMode::Custom(RelayMap)` — only the
//!   configured relays are ever used). n0 public relays/DNS/pkarr are NEVER
//!   contacted unless `allow_n0_public_services = true` is set explicitly.
//! - When `allow_n0_public_services` is true, `presets::N0` is used and
//!   [`EndpointStatus::uses_public_n0`] plus `public_services_notice` mark that
//!   external public infrastructure is in use.
//! - `MemoryLookup` + official `EndpointTicket` (`iroh-tickets` 1.0) handle
//!   offline / small-scale out-of-band addressing.
//! - Optional official `MdnsAddressLookup` (`iroh-mdns-address-lookup` 0.6.x),
//!   self-hosted `DnsAddressLookup` (origin domain configured by the user),
//!   and self-hosted `PkarrPublisher`/`PkarrResolver` (relay URL configured by
//!   the user).

use std::net::SocketAddr;

use iroh::address_lookup::memory::MemoryLookup;
use iroh::address_lookup::{DnsAddressLookup, PkarrPublisher, PkarrResolver};
use iroh::endpoint::{Builder, PortmapperConfig, presets};
use iroh::{Endpoint, EndpointAddr, RelayMode, RelayUrl, SecretKey};
use iroh_mdns_address_lookup::MdnsAddressLookup;
use iroh_tickets::Ticket;
use iroh_tickets::endpoint::EndpointTicket;

use crate::membership::MembershipHooks;

/// Configuration for constructing a member endpoint with explicit relay and
/// discovery components.
#[derive(Debug, Clone)]
pub struct EndpointConfig {
    /// Self-hosted relay URLs. Empty -> `RelayMode::Disabled` (unless n0 enabled).
    pub relay_urls: Vec<String>,
    /// Opt-in to external public n0 infrastructure (`presets::N0`). Default false.
    pub allow_n0_public_services: bool,
    /// Enable official mDNS LAN discovery. Default false.
    pub enable_mdns: bool,
    /// Custom mDNS service name (default official `irohv1` service name).
    pub mdns_service_name: Option<String>,
    /// Self-hosted DNS origin domain for `DnsAddressLookup` (e.g. `"endpoint.mynet.example"`).
    /// Never set to n0's domain unless `allow_n0_public_services` is true.
    pub dns_origin_domain: Option<String>,
    /// Self-hosted pkarr relay URL (e.g. `"https://pkarr.mynet.example"`) for
    /// `PkarrPublisher` and `PkarrResolver`.
    pub pkarr_relay_url: Option<String>,
    /// Explicit socket to bind instead of default wildcard sockets (e.g. `"127.0.0.1:0"`).
    pub bind_socket: Option<String>,
    /// Disable default wildcard IP sockets and bind only `bind_socket` (useful
    /// for deterministic tests). Default false.
    pub loopback_only: bool,
    /// Disable UPnP/NAT-PMP portmapper probing (default true for predictable
    /// non-gateway-touching behaviour; set false to enable port mapping).
    pub disable_portmapper: bool,
}

impl Default for EndpointConfig {
    fn default() -> Self {
        Self {
            relay_urls: Vec::new(),
            allow_n0_public_services: false,
            enable_mdns: false,
            mdns_service_name: None,
            dns_origin_domain: None,
            pkarr_relay_url: None,
            bind_socket: None,
            loopback_only: false,
            disable_portmapper: true,
        }
    }
}

/// Status snapshot surfaced to admin/status outputs. Explicitly reports
/// whether external n0 public services are in use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndpointStatus {
    /// True iff `allow_n0_public_services` selected `presets::N0`.
    pub uses_public_n0: bool,
    /// Human-readable relay mode (e.g. `"disabled"`, `"custom"`, `"n0-default"`).
    pub relay_mode_kind: String,
    /// Configured relay URLs only.
    pub relay_urls: Vec<String>,
    /// Active discovery source labels.
    pub discovery_sources: Vec<String>,
    /// Present only when public external services are used.
    pub public_services_notice: Option<String>,
}

/// Errors from endpoint config, relay maps or ticket decoding.
#[derive(Debug, thiserror::Error)]
pub enum DiscoveryError {
    #[error("invalid relay URL or map: {0}")]
    Relay(String),
    #[error("invalid pkarr URL: {0}")]
    Url(String),
    #[error("invalid bind socket address: {0}")]
    BindAddr(String),
    #[error("endpoint bind failed: {0}")]
    Bind(String),
    #[error("address lookup failed: {0}")]
    AddressLookup(String),
    #[error("invalid endpoint ticket: {0}")]
    Ticket(String),
    #[error("n0 public lookup domain requires allow_n0_public_services")]
    N0DomainRequiresOptIn,
}

/// Result of binding an endpoint with `EndpointConfig`.
///
/// Keeps mDNS/pkarr handles alive so their background tasks run for the
/// lifetime of this struct.
pub struct AisleEndpoint {
    pub endpoint: Endpoint,
    pub memory_lookup: MemoryLookup,
    pub status: EndpointStatus,
    _mdns: Option<MdnsAddressLookup>,
    _pkarr_publisher: Option<PkarrPublisher>,
}

impl std::fmt::Debug for AisleEndpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AisleEndpoint")
            .field("endpoint_id", &self.endpoint.id())
            .field("status", &self.status)
            .finish()
    }
}

impl AisleEndpoint {
    pub fn local_addr(&self) -> EndpointAddr {
        self.endpoint.addr()
    }

    /// Register a peer's out-of-band address in this endpoint's MemoryLookup.
    pub fn add_peer_addr(&self, addr: EndpointAddr) {
        self.memory_lookup.add_endpoint_info(addr);
    }

    /// Parse an official `EndpointTicket` string and register its address.
    pub fn add_peer_ticket_str(&self, ticket_str: &str) -> Result<EndpointAddr, DiscoveryError> {
        let addr = decode_endpoint_ticket(ticket_str)?;
        self.add_peer_addr(addr.clone());
        Ok(addr)
    }
}

/// Convert configured self-hosted relay URLs to a `RelayMode`.
/// Never includes n0 default relays.
pub fn relay_mode_for(urls: &[String]) -> Result<RelayMode, DiscoveryError> {
    if urls.is_empty() {
        return Ok(RelayMode::Disabled);
    }
    let refs: Vec<&str> = urls.iter().map(String::as_str).collect();
    let map =
        iroh::RelayMap::try_from_iter(refs).map_err(|e| DiscoveryError::Relay(e.to_string()))?;
    Ok(RelayMode::Custom(map))
}

impl EndpointConfig {
    pub fn status(&self) -> EndpointStatus {
        let relay_urls: Vec<String> = self.relay_urls.clone();
        let relay_mode_kind = if self.allow_n0_public_services {
            let kind = if relay_urls.is_empty() {
                "n0-default"
            } else {
                "custom"
            };
            kind
        } else if relay_urls.is_empty() {
            "disabled"
        } else {
            "custom"
        };
        let mut sources = vec!["memory".to_string()];
        if self.allow_n0_public_services {
            sources.push("n0-dns".into());
            sources.push("n0-pkarr".into());
        }
        if self.enable_mdns {
            sources.push("mdns".into());
        }
        if let Some(d) = &self.dns_origin_domain {
            sources.push(format!("dns:{d}"));
        }
        if let Some(u) = &self.pkarr_relay_url {
            sources.push(format!("pkarr:{u}"));
        }
        let notice = self.allow_n0_public_services.then(|| {
            "WARNING: using external public n0 relay and address discovery services".to_string()
        });
        EndpointStatus {
            uses_public_n0: self.allow_n0_public_services,
            relay_mode_kind: relay_mode_kind.to_string(),
            relay_urls,
            discovery_sources: sources,
            public_services_notice: notice,
        }
    }

    /// Build an unbound iroh `endpoint::Builder` from this config.
    pub fn builder(
        &self,
        secret_key: Option<SecretKey>,
        memory_lookup: &MemoryLookup,
        hooks: Option<MembershipHooks>,
    ) -> Result<Builder, DiscoveryError> {
        // Preset choice: Minimal by default, N0 ONLY when explicitly opted in.
        let mut builder = if self.allow_n0_public_services {
            Endpoint::builder(presets::N0)
        } else {
            Endpoint::builder(presets::Minimal)
        };

        if let Some(sk) = secret_key {
            builder = builder.secret_key(sk);
        }
        if self.disable_portmapper {
            builder = builder.portmapper_config(PortmapperConfig::Disabled);
        }
        if self.allow_n0_public_services {
            if !self.relay_urls.is_empty() {
                builder = builder.relay_mode(relay_mode_for(&self.relay_urls)?);
            }
            // Preset N0 already configured n0 discovery components.
        } else {
            // Explicitly clear any preset lookups and configure ONLY local MemoryLookup.
            builder = builder
                .relay_mode(relay_mode_for(&self.relay_urls)?)
                .clear_address_lookup()
                .address_lookup(memory_lookup.clone());
        }

        if let Some(h) = hooks {
            builder = builder.hooks(h);
        }
        if self.loopback_only {
            let addr = self.bind_socket.as_deref().unwrap_or("127.0.0.1:0");
            builder = builder
                .clear_ip_transports()
                .bind_addr(addr)
                .map_err(|e| DiscoveryError::BindAddr(e.to_string()))?;
        } else if let Some(addr) = &self.bind_socket {
            let parsed: SocketAddr = addr
                .parse()
                .map_err(|e| DiscoveryError::BindAddr(format!("{addr}: {e}")))?;
            builder = builder
                .bind_addr(parsed)
                .map_err(|e| DiscoveryError::BindAddr(e.to_string()))?;
        }
        Ok(builder)
    }

    /// Bind an endpoint and attach configured official lookup services.
    pub async fn bind(
        &self,
        secret_key: Option<SecretKey>,
        hooks: Option<MembershipHooks>,
    ) -> Result<AisleEndpoint, DiscoveryError> {
        if !self.allow_n0_public_services {
            if let Some(d) = &self.dns_origin_domain {
                if d.contains("iroh.link") || d.contains("n0.computer") {
                    return Err(DiscoveryError::N0DomainRequiresOptIn);
                }
            }
            if let Some(u) = &self.pkarr_relay_url {
                if u.contains("iroh.link") || u.contains("n0.computer") {
                    return Err(DiscoveryError::N0DomainRequiresOptIn);
                }
            }
        }
        let memory_lookup = MemoryLookup::new();
        let builder = self.builder(secret_key, &memory_lookup, hooks)?;
        let ep = builder
            .bind()
            .await
            .map_err(|e| DiscoveryError::Bind(e.to_string()))?;

        let mut mdns_handle = None;
        let mut pkarr_pub = None;

        // Attach non-builder lookup services directly to endpoint's services.
        if let Some(d) = &self.dns_origin_domain {
            let lookup = DnsAddressLookup::builder(d.clone()).build();
            ep.address_lookup()
                .map_err(|e| DiscoveryError::AddressLookup(e.to_string()))?
                .add(lookup);
        }

        if let Some(pkarr_url) = &self.pkarr_relay_url {
            let url = url::Url::parse(pkarr_url).map_err(|e| DiscoveryError::Url(e.to_string()))?;
            let tls_config = ep.tls_config().clone();
            let publisher =
                PkarrPublisher::builder(url.clone()).build(ep.secret_key().clone(), tls_config);
            let resolver = PkarrResolver::builder(url).build(ep.tls_config().clone());
            let services = ep
                .address_lookup()
                .map_err(|e| DiscoveryError::AddressLookup(e.to_string()))?;
            services.add(publisher.clone());
            services.add(resolver);
            pkarr_pub = Some(publisher);
        }

        if self.enable_mdns {
            let mut mb = MdnsAddressLookup::builder();
            if let Some(name) = &self.mdns_service_name {
                mb = mb.service_name(name.clone());
            }
            let mdns = mb
                .build(ep.id())
                .map_err(|e| DiscoveryError::AddressLookup(e.to_string()))?;
            ep.address_lookup()
                .map_err(|e| DiscoveryError::AddressLookup(e.to_string()))?
                .add(mdns.clone());
            mdns_handle = Some(mdns);
        }

        let status = self.status();
        Ok(AisleEndpoint {
            endpoint: ep,
            memory_lookup,
            status,
            _mdns: mdns_handle,
            _pkarr_publisher: pkarr_pub,
        })
    }
}

/// Official `EndpointTicket` helpers (`iroh-tickets` 1.0).
pub fn encode_endpoint_ticket(addr: &EndpointAddr) -> String {
    EndpointTicket::new(addr.clone()).encode_string()
}

pub fn decode_endpoint_ticket(s: &str) -> Result<EndpointAddr, DiscoveryError> {
    let ticket =
        EndpointTicket::decode_string(s).map_err(|e| DiscoveryError::Ticket(e.to_string()))?;
    Ok(ticket.endpoint_addr().clone())
}

pub fn endpoint_ticket(addr: &EndpointAddr) -> EndpointTicket {
    EndpointTicket::new(addr.clone())
}

/// Parse a relay URL string into iroh `RelayUrl`.
pub fn parse_relay_url(s: &str) -> Result<RelayUrl, DiscoveryError> {
    s.parse()
        .map_err(|e| DiscoveryError::Relay(format!("{s}: {e}")))
}
