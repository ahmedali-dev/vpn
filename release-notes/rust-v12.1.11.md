TunnelNest 12.1.11

New since 11.0.3:

- **New main screen:** connection, SNI host, servers, speed graph, connection log and events together. It fits small windows, the sidebar can be minimized, and there is a new logo.
- **WireGuard:** import a file, text, link or QR image. An SNI host can be sent before each handshake.
- **Steadier connections:** downloads survive short problems, reconnecting is faster, and the wait you set is the wait that is used.
- **Backup servers:** another server of the same group takes over when one stays down.
- **SNI host:** change it on the main screen; the app says when a name is not valid.
- **Clearer messages:** the app says whether the internet or the server is down. The log is shorter and can be copied.
- **Themes:** new colors for Ocean.

New servers start with **Compatibility**, which does not verify the server certificate. Choose **Automatic** in the server's settings if your server has a trusted certificate.

Every change: [CHANGELOG.md](https://github.com/ahmedali-dev/vpn/blob/rust-v12.1.11/CHANGELOG.md)

**Packages** (64-bit Intel/AMD): DEB for Ubuntu 24.04, RPM for Fedora 44 and 45, each also as a tarball. They include Xray and sing-box with their licenses. Builds are unsigned; check downloads against `SHA256SUMS.txt`.
