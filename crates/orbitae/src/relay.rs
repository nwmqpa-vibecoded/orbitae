//! Lighthouse relay: let the kernel route mesh traffic `wg0` → `wg0`.
//!
//! Turning on `ip_forward` makes the host a router for *every* interface, so
//! we install our own nftables table that confines forwarding to the mesh:
//!
//! - `wg0` → `wg0`: accepted (the relay itself);
//! - `wg0` → anything else, anything else → `wg0`: dropped (the mesh can't
//!   use the lighthouse as a gateway into its LAN or the internet, and the
//!   outside can't route into the mesh through it);
//! - ICMP redirects out of `wg0`: dropped. Forwarding out of the interface a
//!   packet came in on normally triggers "use this gateway instead"; there is
//!   no such gateway on a WireGuard link.
//!
//! WireGuard's cryptokey routing already stops spoofing: a packet from a
//! node is only accepted if its source is inside that node's allowed IPs (its
//! /32 on the lighthouse).
//!
//! Caveats (see README):
//! - another table with a `drop` policy on forward (Docker, iptables-nft with
//!   `FORWARD DROP`) still applies: an accept here doesn't override it;
//! - a lighthouse that is also a Kubernetes node forwards between `wg0` and
//!   its pods (a pod reaching another node's mesh IP, e.g. the API server
//!   behind the `kubernetes` service): list the pod network with
//!   `--relay-allow`, which accepts `wg0` traffic to and from those prefixes.

pub const TABLE: &str = "orbitae_relay";

/// Atomic nft script: (re)creates the table, so applying twice is harmless.
pub fn ruleset(ifname: &str, allow: &[ipnet::IpNet]) -> String {
    let mut extra = String::new();
    for net in allow {
        let fam = match net {
            ipnet::IpNet::V4(_) => "ip",
            ipnet::IpNet::V6(_) => "ip6",
        };
        extra.push_str(&format!(
            "    iifname \"{ifname}\" {fam} daddr {net} accept comment \"relay-allow\"\n    \
             oifname \"{ifname}\" {fam} saddr {net} accept comment \"relay-allow\"\n"
        ));
    }
    format!(
        r#"add table inet {TABLE}
delete table inet {TABLE}
table inet {TABLE} {{
  chain forward {{
    type filter hook forward priority filter; policy accept;
    iifname "{ifname}" oifname "{ifname}" accept
{extra}    iifname "{ifname}" counter drop comment "mesh -> elsewhere"
    oifname "{ifname}" counter drop comment "elsewhere -> mesh"
  }}
  chain output {{
    type filter hook output priority filter; policy accept;
    oifname "{ifname}" icmp type redirect drop
  }}
}}
"#
    )
}

#[cfg(target_os = "linux")]
pub fn enable(ifname: &str, allow: &[ipnet::IpNet]) -> anyhow::Result<()> {
    nft(&ruleset(ifname, allow))?;
    // After the filter is in place, never before.
    std::fs::write("/proc/sys/net/ipv4/ip_forward", "1")?;
    tracing::info!(
        interface = ifname,
        "relay enabled (forwarding confined to the mesh)"
    );
    Ok(())
}

/// Removes our table. `ip_forward` is left on: other software on the host may
/// rely on it, and without our table forwarding is back to the host's policy.
#[cfg(target_os = "linux")]
pub fn disable() {
    let out = nft_command()
        .args(["delete", "table", "inet", TABLE])
        .output();
    match out {
        Ok(o) if o.status.success() => tracing::info!("relay table removed"),
        Ok(o) => tracing::warn!(
            error = %String::from_utf8_lossy(&o.stderr).trim(),
            "removing relay table failed"
        ),
        Err(e) => tracing::warn!(error = %e, "removing relay table failed"),
    }
}

/// `nft` in its **own process group**. We run it during shutdown, right
/// after a SIGTERM; supervisors such as `timeout` (and shells) signal the
/// whole process group, and a fast shutdown can spawn `nft` before that
/// group-wide signal lands, killing it mid-cleanup.
#[cfg(target_os = "linux")]
fn nft_command() -> std::process::Command {
    use std::os::unix::process::CommandExt;
    let mut cmd = std::process::Command::new("nft");
    cmd.process_group(0);
    cmd
}

#[cfg(target_os = "linux")]
fn nft(script: &str) -> anyhow::Result<()> {
    use std::io::Write;
    use std::process::Stdio;
    let mut child = nft_command()
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| anyhow::anyhow!("running nft (is nftables installed?): {e}"))?;
    child
        .stdin
        .take()
        .expect("piped")
        .write_all(script.as_bytes())?;
    let out = child.wait_with_output()?;
    anyhow::ensure!(
        out.status.success(),
        "nft failed: {}",
        String::from_utf8_lossy(&out.stderr).trim()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ruleset_confines_forwarding_to_the_interface() {
        let r = ruleset("wg0", &[]);
        assert!(r.starts_with("add table inet orbitae_relay\ndelete table"));
        assert!(r.contains(r#"iifname "wg0" oifname "wg0" accept"#));
        assert!(r.contains(r#"iifname "wg0" counter drop"#));
        assert!(r.contains(r#"oifname "wg0" counter drop"#));
        // accept must come before the drops (first match wins).
        assert!(r.find("accept\n").unwrap() < r.find(r#"iifname "wg0" counter drop"#).unwrap());
        assert!(!r.contains("relay-allow"));
    }

    #[test]
    fn relay_allow_accepts_both_directions_before_the_drops() {
        let r = ruleset("wg0", &["10.244.0.0/16".parse().unwrap()]);
        let fwd = r
            .find(r#"iifname "wg0" ip daddr 10.244.0.0/16 accept"#)
            .unwrap();
        let back = r
            .find(r#"oifname "wg0" ip saddr 10.244.0.0/16 accept"#)
            .unwrap();
        let drop = r.find(r#"iifname "wg0" counter drop"#).unwrap();
        assert!(fwd < drop && back < drop);
    }
}
