use aisle::{auth, extension, fabric, flow};

fn assert_object_safe<T: ?Sized>() {}

#[test]
fn all_layer_traits_are_object_safe() {
    assert_object_safe::<dyn auth::Auth>();
    assert_object_safe::<dyn auth::PasswordUnlocker>();
    assert_object_safe::<dyn auth::HardwareKeyUnlocker>();
    assert_object_safe::<dyn auth::RootAuthorizer>();
    assert_object_safe::<dyn auth::AuthorizationVerifier>();
    assert_object_safe::<dyn auth::CredentialIssuer>();
    assert_object_safe::<dyn auth::CredentialVerifier>();
    assert_object_safe::<dyn auth::RevocationIssuer>();
    assert_object_safe::<dyn auth::RevocationVerifier>();
    assert_object_safe::<dyn auth::HardwareKeyRegistrar>();
    assert_object_safe::<dyn auth::IdentitySeedBackup>();

    assert_object_safe::<dyn fabric::Fabric>();
    assert_object_safe::<dyn fabric::TunDevice>();
    assert_object_safe::<dyn fabric::ByteStream>();
    assert_object_safe::<dyn fabric::PacketStream>();
    assert_object_safe::<dyn fabric::Link>();
    assert_object_safe::<dyn fabric::Listener>();
    assert_object_safe::<dyn fabric::Dialer>();
    assert_object_safe::<dyn fabric::WireCodec>();
    assert_object_safe::<dyn fabric::HopHandshake>();
    assert_object_safe::<dyn fabric::EndToEndCipher>();
    assert_object_safe::<dyn fabric::Addressing>();
    assert_object_safe::<dyn fabric::NeighborTable>();
    assert_object_safe::<dyn fabric::AddressAnnouncer>();
    assert_object_safe::<dyn fabric::Gossip>();
    assert_object_safe::<dyn fabric::GossipVerifier>();
    assert_object_safe::<dyn fabric::LanDiscovery>();

    assert_object_safe::<dyn flow::FlowController>();
    assert_object_safe::<dyn flow::Probe>();
    assert_object_safe::<dyn flow::CandidateEnumerator>();
    assert_object_safe::<dyn flow::PathScorer>();
    assert_object_safe::<dyn flow::PathSelector>();
    assert_object_safe::<dyn flow::Deduplicator>();

    assert_object_safe::<dyn extension::ExtensionHost>();
    assert_object_safe::<dyn extension::PluginRuntime>();
    assert_object_safe::<dyn extension::RunningPlugin>();
    assert_object_safe::<dyn extension::PackageStore>();
    assert_object_safe::<dyn extension::PluginManifestVerifier>();
    assert_object_safe::<dyn extension::PackageDistributor>();
    assert_object_safe::<dyn extension::VirtualSocket>();
    assert_object_safe::<dyn extension::VirtualListener>();
    assert_object_safe::<dyn extension::OutboundPolicyHook>();
    assert_object_safe::<dyn extension::PacketInterceptor>();
    assert_object_safe::<dyn extension::EventSubscription>();
    assert_object_safe::<dyn extension::ExtensionSdk>();
    assert_object_safe::<dyn extension::HookRegistry>();
}
