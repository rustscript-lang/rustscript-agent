use rustscript_agent::{
    RunCancellation,
    auth::{
        host::{AuthHost, auth_host_catalog},
        oauth::{
            CredentialUse, OAuthError, OAuthHost, ProviderRequest, ScriptedBrowser,
            ScriptedCallback, ScriptedCancel, ScriptedClock, ScriptedHttpsTransport,
            TrustedEndpoint,
        },
    },
};
use rustscript_vm::{
    CompileSourceFileOptions, HostFunctionRegistry, SourceFlavor, Value, Vm, VmStatus,
    compile_source_at_path_with_flavor_and_options,
};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

static AUTH_TRANSPORT_PROGRAM_COMPILE_CALLS: AtomicUsize = AtomicUsize::new(0);

const SOURCE: &str = "use config; pub fn run(home: resource<auth.host_home>) -> resource<auth.policy> { config::load_snapshot(&home).policy_handle }";

fn fixture_home() -> PathBuf {
    let root = PathBuf::from(std::env::var("RUSTSCRIPT_AGENT_TEST_TMP").expect("assigned temp"));
    let home = root.join(format!(
        "transport-policy-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    fs::create_dir_all(&home).expect("private home");
    #[cfg(unix)]
    fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).expect("home mode");
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/config_auth_rss");
    fs::copy(fixture.join("config.yaml"), home.join("config.yaml")).expect("config");
    let auth = fs::read_to_string(fixture.join("auth.yaml"))
        .expect("auth fixture")
        .replace("1788440000000", "1900000000000");
    fs::write(home.join("auth.yaml"), auth).expect("auth");
    #[cfg(unix)]
    for name in ["config.yaml", "auth.yaml"] {
        fs::set_permissions(home.join(name), fs::Permissions::from_mode(0o600)).expect("file mode");
    }
    home
}

fn shared_transport_policy_catalog() -> &'static Arc<rustscript_vm::HostApiCatalog> {
    static CATALOG: std::sync::OnceLock<Arc<rustscript_vm::HostApiCatalog>> =
        std::sync::OnceLock::new();
    CATALOG.get_or_init(auth_host_catalog)
}

fn cached_transport_policy_program() -> (
    Arc<rustscript_vm::HostApiCatalog>,
    Arc<rustscript_vm::Program>,
) {
    // SOURCE, module path, RustScript flavor and default options are fixed here.
    static CONTEXT: std::sync::OnceLock<(
        Arc<rustscript_vm::HostApiCatalog>,
        Arc<rustscript_vm::Program>,
    )> = std::sync::OnceLock::new();
    let (catalog, program) = CONTEXT.get_or_init(|| {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/config_auth_rss/config.yaml");
        let catalog = Arc::clone(shared_transport_policy_catalog());
        let options =
            CompileSourceFileOptions::default().with_host_api_catalog(Arc::clone(&catalog));
        AUTH_TRANSPORT_PROGRAM_COMPILE_CALLS.fetch_add(1, Ordering::SeqCst);
        let compiled = compile_source_at_path_with_flavor_and_options(
            &path,
            SOURCE,
            SourceFlavor::RustScript,
            options,
        )
        .expect("compile real RSS file");
        (catalog, Arc::new(compiled.program))
    });
    assert!(Arc::ptr_eq(catalog, shared_transport_policy_catalog()));
    (Arc::clone(catalog), Arc::clone(program))
}

fn vm_for() -> Vm {
    let (catalog, program) = cached_transport_policy_program();
    let mut vm = Vm::new_shared(program);
    let mut registry = HostFunctionRegistry::restricted();
    AuthHost::new(
        fixture_home(),
        RunCancellation::with_timeout(Duration::from_secs(30)),
    )
    .expect("registration host")
    .register(&mut registry, catalog.as_ref())
    .expect("register");
    registry.bind_vm_cached(&mut vm).expect("bind registry");
    assert!(matches!(vm.run().expect("root"), VmStatus::Halted));
    vm
}

fn policy(vm: &mut Vm, host: &AuthHost) -> Value {
    let context = host.bind_vm(vm).expect("bind home");
    let Value::Map(entries) = context else {
        panic!("context")
    };
    let home = entries
        .iter()
        .find_map(|(k, v)| {
            matches!(k, Value::String(s) if s.as_ref() == "host_home").then(|| v.clone())
        })
        .expect("home");
    let callable = vm.resolve_exported_callable("run").expect("export");
    vm.invoke_callable(callable, &[home])
        .expect("RSS snapshot policy")
}

fn endpoints(entries: &[(&str, &str)]) -> Vec<TrustedEndpoint> {
    entries
        .iter()
        .map(|(authority, path_prefix)| TrustedEndpoint {
            authority: (*authority).to_string(),
            path_prefix: (*path_prefix).to_string(),
        })
        .collect()
}

fn fake_oauth_host() -> (OAuthHost, Arc<ScriptedHttpsTransport>) {
    let transport = Arc::new(ScriptedHttpsTransport::new());
    let host = OAuthHost::new(
        transport.clone(),
        Arc::new(ScriptedCallback::new()),
        Arc::new(ScriptedBrowser::new()),
        Arc::new(ScriptedClock::new(1_900_000_000_000)),
        Arc::new(ScriptedCancel::new()),
    );
    (host, transport)
}

fn request(path: &str) -> ProviderRequest {
    ProviderRequest {
        method: "GET".into(),
        path: path.into(),
        public_headers: BTreeMap::new(),
        public_body: String::new(),
        credential_id: "fixture-codex".into(),
    }
}

#[test]
fn trailing_slash_base_admits_descendants_only_on_its_authority() {
    let home = fixture_home();
    let first_home = home.clone();
    let config_path = home.join("config.yaml");
    let original = fs::read_to_string(&config_path).expect("config");
    fs::write(
        &config_path,
        original
            .replace(
                "https://chatgpt.com/backend-api/codex",
                "https://api.example.test/api/",
            )
            .replace(
                "issuer: https://auth.openai.com",
                "issuer: https://api.example.test",
            ),
    )
    .expect("trailing base URL");
    let host =
        AuthHost::new(home, RunCancellation::with_timeout(Duration::from_secs(30))).expect("host");
    let mut vm = vm_for();
    let issued = policy(&mut vm, &host);
    let trusted = host
        .trusted_transport_policy(&mut vm, &issued, "fixture-codex")
        .expect("host-issued policy");
    assert!(trusted.endpoints.contains(&TrustedEndpoint {
        authority: "api.example.test".into(),
        path_prefix: "/api".into(),
    }));
    let (oauth, transport) = fake_oauth_host();
    transport.push_raw(200, "{}");
    oauth
        .transport(&trusted, request("/api/chat"), CredentialUse::None)
        .expect("admitted descendant");
    assert_eq!(
        transport.take_sent()[0].url,
        "https://api.example.test/api/chat"
    );
    assert!(matches!(
        oauth.transport(&trusted, request("/apiish"), CredentialUse::None),
        Err(OAuthError::PathDenied { .. })
    ));
    assert!(transport.take_sent().is_empty());

    let second_home = fixture_home();
    let second_auth = AuthHost::new(
        second_home.clone(),
        RunCancellation::with_timeout(Duration::from_secs(30)),
    )
    .expect("second host");
    let mut second_vm = vm_for();
    let second_issued = policy(&mut second_vm, &second_auth);
    let second_trusted = second_auth
        .trusted_transport_policy(&mut second_vm, &second_issued, "fixture-codex")
        .expect("second VM receives an independently bound policy");
    assert_ne!(first_home, second_home);
    assert!(second_trusted.endpoints.contains(&TrustedEndpoint {
        authority: "chatgpt.com".into(),
        path_prefix: "/backend-api/codex".into(),
    }));
    assert_eq!(
        AUTH_TRANSPORT_PROGRAM_COMPILE_CALLS.load(Ordering::SeqCst),
        1,
        "independent policy VMs share only the immutable RSS program"
    );
}

#[test]
fn root_base_admits_descendants_on_only_its_authority() {
    let home = fixture_home();
    let config_path = home.join("config.yaml");
    let original = fs::read_to_string(&config_path).expect("config");
    fs::write(
        &config_path,
        original
            .replace(
                "https://chatgpt.com/backend-api/codex",
                "https://api.example.test/",
            )
            .replace("https://auth.openai.com", "https://api.example.test"),
    )
    .expect("single-authority root");
    let host =
        AuthHost::new(home, RunCancellation::with_timeout(Duration::from_secs(30))).expect("host");
    let mut vm = vm_for();
    let issued = policy(&mut vm, &host);
    let trusted = host
        .trusted_transport_policy(&mut vm, &issued, "fixture-codex")
        .expect("single-authority policy");
    assert_eq!(
        trusted.endpoints[0],
        endpoints(&[("api.example.test", "")])[0]
    );
    assert!(
        trusted
            .endpoints
            .iter()
            .all(|e| e.authority == "api.example.test")
    );
    let (oauth, transport) = fake_oauth_host();
    transport.push_raw(200, "{}");
    oauth
        .transport(&trusted, request("/v1/chat"), CredentialUse::None)
        .expect("root descendant");
    assert_eq!(
        transport.take_sent()[0].url,
        "https://api.example.test/v1/chat"
    );
}

#[test]
fn root_base_with_distinct_authority_token_endpoint_is_rejected() {
    let home = fixture_home();
    let config_path = home.join("config.yaml");
    let original = fs::read_to_string(&config_path).expect("config");
    fs::write(
        &config_path,
        original.replace(
            "https://chatgpt.com/backend-api/codex",
            "https://chatgpt.com/",
        ),
    )
    .expect("root base");
    let host =
        AuthHost::new(home, RunCancellation::with_timeout(Duration::from_secs(30))).expect("host");
    let mut vm = vm_for();
    let issued = policy(&mut vm, &host);
    let failure = host
        .trusted_transport_policy(&mut vm, &issued, "fixture-codex")
        .expect_err("root overlaps distinct-authority token endpoint");
    assert!(failure.to_string().contains("transport_endpoint_ambiguous"));
}

#[test]
fn trailing_slash_relative_oauth_path_admits_descendants_on_issuer() {
    let home = fixture_home();
    let config_path = home.join("config.yaml");
    let original = fs::read_to_string(&config_path).expect("config");
    fs::write(
        &config_path,
        original.replace(
            "authorization_path: /codex/device",
            "authorization_path: /signin/",
        ),
    )
    .expect("relative oauth path");
    let host =
        AuthHost::new(home, RunCancellation::with_timeout(Duration::from_secs(30))).expect("host");
    let mut vm = vm_for();
    let issued = policy(&mut vm, &host);
    let trusted = host
        .trusted_transport_policy(&mut vm, &issued, "fixture-codex")
        .expect("relative policy");
    assert!(
        trusted
            .endpoints
            .contains(&endpoints(&[("auth.openai.com", "/signin")])[0])
    );
    let (oauth, transport) = fake_oauth_host();
    transport.push_raw(200, "{}");
    oauth
        .transport(&trusted, request("/signin/callback"), CredentialUse::None)
        .expect("relative descendant");
    assert_eq!(
        transport.take_sent()[0].url,
        "https://auth.openai.com/signin/callback"
    );
}

#[test]
fn trusted_policy_uses_only_frozen_credential_endpoints_and_owner_identity() {
    let mut vm = vm_for();
    let host = AuthHost::new(
        fixture_home(),
        RunCancellation::with_timeout(Duration::from_secs(30)),
    )
    .expect("host");
    let issued = policy(&mut vm, &host);
    let before = Instant::now();
    let trusted = host
        .trusted_transport_policy(&mut vm, &issued, "fixture-codex")
        .expect("policy");
    assert_eq!(trusted.generation, 1);
    assert!(!trusted.run_id.is_empty());
    assert!(trusted.deadline > before);
    assert!(trusted.deadline <= before + Duration::from_secs(30));
    assert_eq!(
        trusted.allowed_header_names,
        BTreeSet::from(["accept".to_string(), "content-type".to_string()])
    );
    assert_eq!(
        trusted.endpoints,
        endpoints(&[
            ("chatgpt.com", "/backend-api/codex"),
            ("auth.openai.com", "/oauth/token"),
            ("auth.openai.com", "/codex/device"),
            ("auth.openai.com", "/api/accounts/deviceauth/usercode"),
            ("auth.openai.com", "/api/accounts/deviceauth/token"),
        ])
    );
    let alias = issued.clone();
    let again = host
        .trusted_transport_policy(&mut vm, &alias, "fixture-codex")
        .expect("same VM borrow alias");
    assert_eq!(again.run_id, trusted.run_id);
    assert_eq!(again.deadline, trusted.deadline);
}

#[test]
fn policy_rejects_unadmitted_ids_wrong_host_and_unissued_resources() {
    let mut vm = vm_for();
    let home = fixture_home();
    let host = AuthHost::new(
        &home,
        RunCancellation::with_timeout(Duration::from_secs(30)),
    )
    .expect("host");
    let issued = policy(&mut vm, &host);
    for id in ["unlisted", "", "../fixture-codex"] {
        assert!(
            host.trusted_transport_policy(&mut vm, &issued, id).is_err(),
            "unauthorized ID: {id}"
        );
    }
    let foreign = AuthHost::new(home, RunCancellation::with_timeout(Duration::from_secs(30)))
        .expect("foreign");
    assert!(
        foreign
            .trusted_transport_policy(&mut vm, &issued, "fixture-codex")
            .is_err()
    );
    for fake in [
        Value::Int(0),
        Value::Int(-1),
        Value::Int(i64::MAX),
        Value::string("forged"),
    ] {
        assert!(
            host.trusted_transport_policy(&mut vm, &fake, "fixture-codex")
                .is_err()
        );
    }
}

#[test]
fn policy_rejects_cross_vm_copies_and_reset_handles() {
    let mut origin = vm_for();
    let host = AuthHost::new(
        fixture_home(),
        RunCancellation::with_timeout(Duration::from_secs(30)),
    )
    .expect("host");
    let issued = policy(&mut origin, &host);
    let mut target = vm_for();
    let target_policy = policy(&mut target, &host);
    assert!(
        host.trusted_transport_policy(&mut target, &issued, "fixture-codex")
            .is_err()
    );
    assert!(
        host.trusted_transport_policy(&mut origin, &target_policy, "fixture-codex")
            .is_err()
    );
    let first = host
        .trusted_transport_policy(&mut origin, &issued, "fixture-codex")
        .expect("original");
    origin.reset_for_reuse().expect("reset VM scope");
    assert!(matches!(origin.run().expect("root"), VmStatus::Halted));
    assert!(
        host.trusted_transport_policy(&mut origin, &issued, "fixture-codex")
            .is_err()
    );
    let fresh = policy(&mut origin, &host);
    let second = host
        .trusted_transport_policy(&mut origin, &fresh, "fixture-codex")
        .expect("new owner");
    assert_ne!(first.run_id, second.run_id);
    assert!(
        host.trusted_transport_policy(&mut origin, &issued, "fixture-codex")
            .is_err()
    );
}

#[test]
fn reload_keeps_existing_policy_frozen_and_new_bind_sees_new_credential() {
    let home = fixture_home();
    let host = AuthHost::new(
        &home,
        RunCancellation::with_timeout(Duration::from_secs(30)),
    )
    .expect("host");
    let mut old_vm = vm_for();
    let old_handle = policy(&mut old_vm, &host);
    let old = host
        .trusted_transport_policy(&mut old_vm, &old_handle, "fixture-codex")
        .expect("old");
    let config_path = home.join("config.yaml");
    let config = fs::read_to_string(&config_path)
        .expect("config")
        .replace("auth: fixture-codex", "auth: new-credential")
        .replace(
            "https://chatgpt.com/backend-api/codex",
            "https://new.example.test/v2",
        );
    fs::write(&config_path, config).expect("rewrite config");
    let auth_path = home.join("auth.yaml");
    fs::write(
        &auth_path,
        fs::read_to_string(&auth_path)
            .expect("auth")
            .replace("fixture-codex:", "new-credential:"),
    )
    .expect("rewrite auth");
    assert_eq!(host.reload().expect("reload"), 2);
    let frozen = host
        .trusted_transport_policy(&mut old_vm, &old_handle, "fixture-codex")
        .expect("frozen");
    assert_eq!(frozen.endpoints, old.endpoints);
    assert_eq!(frozen.run_id, old.run_id);
    assert_eq!(frozen.generation, old.generation);
    assert!(
        host.trusted_transport_policy(&mut old_vm, &old_handle, "new-credential")
            .is_err()
    );
    let mut new_vm = vm_for();
    let new_handle = policy(&mut new_vm, &host);
    let new = host
        .trusted_transport_policy(&mut new_vm, &new_handle, "new-credential")
        .expect("new");
    assert_eq!(new.generation, 2);
    assert_ne!(new.run_id, frozen.run_id);
    assert!(new.endpoints.contains(&TrustedEndpoint {
        authority: "new.example.test".into(),
        path_prefix: "/v2".into()
    }));
    assert!(!new.endpoints.contains(&TrustedEndpoint {
        authority: "chatgpt.com".into(),
        path_prefix: "/backend-api/codex".into()
    }));
    assert!(
        host.trusted_transport_policy(&mut new_vm, &new_handle, "fixture-codex")
            .is_err()
    );
}

#[test]
fn revoked_cancelled_and_expired_owners_cannot_derive_transport() {
    for invalidate in ["revoke", "cancel", "expire"] {
        let mut vm = vm_for();
        let cancellation = RunCancellation::with_timeout(if invalidate == "expire" {
            Duration::from_secs(2)
        } else {
            Duration::from_secs(30)
        });
        let host = AuthHost::new(fixture_home(), cancellation.clone()).expect("host");
        let issued = policy(&mut vm, &host);
        let active = host
            .trusted_transport_policy(&mut vm, &issued, "fixture-codex")
            .expect("active");
        match invalidate {
            "revoke" => host.revoke(),
            "cancel" => {
                cancellation.request(rustscript_agent::CancellationReason::Requested);
            }
            "expire" => std::thread::sleep(
                active.deadline.saturating_duration_since(Instant::now())
                    + Duration::from_millis(5),
            ),
            _ => unreachable!(),
        }
        assert!(
            host.trusted_transport_policy(&mut vm, &issued, "fixture-codex")
                .is_err(),
            "{invalidate}"
        );
    }
}

fn add_provider(home: &Path, name: &str, base_url: &str, id: &str, oauth: &str) {
    let path = home.join("config.yaml");
    let config = fs::read_to_string(&path).expect("config");
    let extra = format!(
        "  {name}:\n    protocol: synthetic\n    base_url: {base_url}\n    auth: {id}\n{oauth}"
    );
    let config = config.replace("workspaces:\n", &format!("{extra}workspaces:\n"));
    assert_ne!(config, fs::read_to_string(&path).expect("original"));
    fs::write(path, config).expect("extra provider");
}

#[test]
fn multiple_credentials_do_not_aggregate_authorities_and_issuer_falls_back_to_base() {
    let home = fixture_home();
    let auth_path = home.join("auth.yaml");
    let original = fs::read_to_string(&auth_path).expect("auth");
    let second = original.replace("fixture-codex:", "fixture-second:");
    fs::write(
        &auth_path,
        format!(
            "{original}{}",
            second
                .strip_prefix("version: 1\ncredentials:\n")
                .expect("credential entry")
        ),
    )
    .expect("auth with second ID");
    add_provider(
        &home,
        "other",
        "https://other.example.test:8443/api",
        "fixture-second",
        "    oauth:\n      authorization_path: /signin\n",
    );
    let host =
        AuthHost::new(home, RunCancellation::with_timeout(Duration::from_secs(30))).expect("host");
    let mut vm = vm_for();
    let issued = policy(&mut vm, &host);
    let first = host
        .trusted_transport_policy(&mut vm, &issued, "fixture-codex")
        .expect("first");
    let second = host
        .trusted_transport_policy(&mut vm, &issued, "fixture-second")
        .expect("second");
    assert_eq!(
        second.endpoints,
        endpoints(&[
            ("other.example.test:8443", "/api"),
            ("other.example.test:8443", "/signin")
        ])
    );
    assert!(
        first
            .endpoints
            .iter()
            .all(|e| e.authority != "other.example.test:8443")
    );
    assert_eq!(first.run_id, second.run_id);
    assert_eq!(first.deadline, second.deadline);
}

#[test]
fn same_credential_multi_provider_cross_authority_overlap_is_denied() {
    for conflicting_path in [
        "/backend-api/codex",
        "/backend-api/codex/",
        "/backend-api/codex/child",
        "/backend-api/codex/child/",
    ] {
        let home = fixture_home();
        add_provider(
            &home,
            "another",
            &format!("https://another.example.test{conflicting_path}"),
            "fixture-codex",
            "",
        );
        let host = AuthHost::new(home, RunCancellation::with_timeout(Duration::from_secs(30)))
            .expect("host");
        let mut vm = vm_for();
        let issued = policy(&mut vm, &host);
        let failure = host
            .trusted_transport_policy(&mut vm, &issued, "fixture-codex")
            .expect_err("cross-authority overlap");
        assert!(failure.to_string().contains("transport_endpoint_ambiguous"));
    }
}

#[test]
fn same_credential_duplicate_endpoint_on_same_authority_is_deduplicated() {
    let home = fixture_home();
    add_provider(
        &home,
        "another",
        "https://chatgpt.com/backend-api/codex/",
        "fixture-codex",
        "",
    );
    let host =
        AuthHost::new(home, RunCancellation::with_timeout(Duration::from_secs(30))).expect("host");
    let mut vm = vm_for();
    let issued = policy(&mut vm, &host);
    let trusted = host
        .trusted_transport_policy(&mut vm, &issued, "fixture-codex")
        .expect("same authority");
    assert_eq!(
        trusted
            .endpoints
            .iter()
            .filter(|e| e.authority == "chatgpt.com" && e.path_prefix == "/backend-api/codex")
            .count(),
        1
    );
}
