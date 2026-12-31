//! First-use SSH keys are remembered across sessions and never replaced
//! silently.
use tunnelnest::store::Store;

#[test]
fn first_key_sticks_until_the_user_forgets_it() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("profiles.sqlite3");
    let (first, second) = ("SHA256:aaaa", "SHA256:bbbb");
    {
        let store = Store::open(&path).unwrap();
        assert_eq!(store.remembered_host_key("vpn.test", 443).unwrap(), None);
        store.remember_host_key("vpn.test", 443, first).unwrap();
        store.remember_host_key("VPN.test", 443, second).unwrap();
        assert!(store.remember_host_key("vpn.test", 443, "bad").is_err());
    }
    let store = Store::open(&path).unwrap();
    let known = |port| store.remembered_host_key("vpn.test", port).unwrap();
    assert_eq!(known(443).as_deref(), Some(first));
    assert_eq!(known(22), None);
    assert!(store.forget_host_key("vpn.test", 443).unwrap());
    assert!(!store.forget_host_key("vpn.test", 443).unwrap());
    assert_eq!(known(443), None);
}
