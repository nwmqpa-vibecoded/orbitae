//! `orbitae`: the mesh agent.
//!
//! ```text
//! orbitae ca init        create a development CA
//! orbitae lighthouse     enrolment API (allocation + certificate issuing)
//! orbitae enroll         first-boot enrolment of a node
//! orbitae renew          renew the node certificate now (the agent does it on its own)
//! orbitae token add      register a one-time join token in etcd
//! orbitae agent          run the node agent (wg0 + paths)
//! orbitae peers          list mesh nodes from a lighthouse (verified records)
//! ```

mod agent;
mod api;
mod lighthouse;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))] // relaying is Linux-only
mod relay;
mod state;
mod tls;

use std::path::PathBuf;

use clap::{Parser, Subcommand};
use orbitae_core::Role;

#[derive(Parser)]
#[command(version, about = "orbitae mesh agent")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// CA management.
    Ca {
        #[command(subcommand)]
        cmd: CaCmd,
    },
    /// Run the lighthouse enrolment API.
    Lighthouse(lighthouse::Args),
    /// Enrol this node with a lighthouse (first boot).
    Enroll {
        /// Lighthouse URL, e.g. https://alloc.nebulis.dev (a load balancer is fine).
        #[arg(long, env = "ORBITAE_LIGHTHOUSE")]
        lighthouse: String,
        /// One-time join token.
        #[arg(long, env = "ORBITAE_JOIN_TOKEN")]
        token: String,
        /// Node name (DNS label). Defaults to the hostname.
        #[arg(long)]
        name: Option<String>,
        /// Roles to request; must be allowed by the token.
        #[arg(long, value_delimiter = ',', default_value = "worker")]
        roles: Vec<Role>,
        #[arg(long, default_value = "/var/lib/orbitae")]
        state_dir: PathBuf,
        /// CA of the lighthouse API's TLS certificate (if not publicly trusted).
        /// Saved in the state directory for the agent and renewals.
        #[arg(long, env = "ORBITAE_LIGHTHOUSE_CA")]
        lighthouse_ca: Option<PathBuf>,
        /// Allow sending the join token over plain HTTP to a remote host.
        #[arg(long)]
        allow_http: bool,
    },
    /// Renew the node certificate now. The agent renews on its own; this is
    /// for operators and scripts.
    Renew {
        /// Lighthouse URL(s), repeatable or comma-separated.
        #[arg(
            long = "lighthouse",
            env = "ORBITAE_LIGHTHOUSE",
            value_delimiter = ',',
            required = true
        )]
        lighthouses: Vec<String>,
        #[arg(long, default_value = "/var/lib/orbitae")]
        state_dir: PathBuf,
        #[arg(long, env = "ORBITAE_LIGHTHOUSE_CA")]
        lighthouse_ca: Option<PathBuf>,
    },
    /// Development helpers for the lighthouse API's TLS.
    Tls {
        #[command(subcommand)]
        cmd: TlsCmd,
    },
    /// Join tokens (admin: talks to etcd directly).
    Token {
        #[command(subcommand)]
        cmd: TokenCmd,
    },
    /// Run the node agent.
    Agent(agent::Args),
    /// List mesh nodes from the lighthouses' registry, verified against the
    /// mesh CA: one `name mesh-ip roles` line each, sorted by IP. For
    /// boot-time discovery on an enrolled node (etcd members, API servers).
    Peers {
        #[arg(
            long = "lighthouse",
            env = "ORBITAE_LIGHTHOUSE",
            value_delimiter = ',',
            required = true
        )]
        lighthouses: Vec<String>,
        #[arg(long, default_value = "/var/lib/orbitae")]
        state_dir: PathBuf,
        #[arg(long, env = "ORBITAE_LIGHTHOUSE_CA")]
        lighthouse_ca: Option<PathBuf>,
        /// Only nodes with this role.
        #[arg(long)]
        role: Option<Role>,
    },
}

#[derive(Subcommand)]
enum TokenCmd {
    /// Register a one-time join token and print it. Run where etcd is
    /// reachable (a lighthouse). The store keeps only its hash.
    Add {
        #[arg(long, env = "ORBITAE_ETCD", value_delimiter = ',', required = true)]
        etcd: Vec<String>,
        /// Roles the token allows.
        #[arg(long, value_delimiter = ',', default_value = "worker")]
        roles: Vec<Role>,
    },
}

#[derive(Subcommand)]
enum TlsCmd {
    /// Create a private CA and a server certificate for the lighthouse API
    /// (`ca.pem`, `tls.crt`, `tls.key`). Production: a real certificate, or
    /// a gateway in front.
    SelfSigned {
        #[arg(long)]
        out: PathBuf,
        /// DNS names or IP addresses the lighthouse is reached at (repeatable).
        #[arg(long = "name", required = true)]
        names: Vec<String>,
        #[arg(long, default_value_t = 365)]
        days: i64,
    },
}

#[derive(Subcommand)]
enum CaCmd {
    /// Create a self-signed development CA (production: intermediate under an offline root).
    Init {
        #[arg(long)]
        out: PathBuf,
        #[arg(long, default_value = "orbitae CA")]
        name: String,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    match Cli::parse().cmd {
        Cmd::Ca {
            cmd: CaCmd::Init { out, name },
        } => {
            let ca = orbitae_core::Authority::generate(&name, "unused")?;
            std::fs::create_dir_all(&out)?;
            state::write_private(&out.join("ca.key"), ca.key_pem().as_bytes())?;
            std::fs::write(out.join("ca.pem"), ca.cert_pem())?;
            println!("CA written to {}", out.display());
            Ok(())
        }
        Cmd::Lighthouse(args) => lighthouse::run(args).await,
        Cmd::Enroll {
            lighthouse,
            token,
            name,
            roles,
            state_dir,
            lighthouse_ca,
            allow_http,
        } => {
            let name = match name {
                Some(n) => n,
                None => hostname()?,
            };
            let cert = state::enroll(
                &lighthouse,
                &token,
                &name,
                &roles,
                &state_dir,
                lighthouse_ca.as_deref(),
                allow_http,
            )
            .await?;
            println!(
                "enrolled {} as {} (roles: {})",
                cert.name,
                cert.mesh_ip,
                Role::join(&cert.roles)
            );
            Ok(())
        }
        Cmd::Tls {
            cmd: TlsCmd::SelfSigned { out, names, days },
        } => {
            tls::self_signed(&out, &names, days)?;
            println!(
                "wrote {0}/ca.pem, {0}/tls.crt, {0}/tls.key (give ca.pem to clients: --lighthouse-ca)",
                out.display()
            );
            Ok(())
        }
        Cmd::Renew {
            lighthouses,
            state_dir,
            lighthouse_ca,
        } => {
            let cert = state::renew(&lighthouses, &state_dir, lighthouse_ca.as_deref()).await?;
            let expires = time::OffsetDateTime::from_unix_timestamp(cert.not_after_unix)?
                .format(&time::format_description::well_known::Rfc3339)?;
            println!(
                "renewed {} ({}), valid until {expires}",
                cert.name, cert.mesh_ip
            );
            Ok(())
        }
        Cmd::Token {
            cmd: TokenCmd::Add { etcd, roles },
        } => token_add(&etcd, roles).await,
        Cmd::Agent(args) => agent::run(args).await,
        Cmd::Peers {
            lighthouses,
            state_dir,
            lighthouse_ca,
            role,
        } => {
            for (name, ip, roles) in
                agent::list_peers(&lighthouses, &state_dir, lighthouse_ca.as_deref(), role).await?
            {
                println!("{name} {ip} {roles}");
            }
            Ok(())
        }
    }
}

#[cfg(feature = "etcd")]
async fn token_add(etcd: &[String], roles: Vec<Role>) -> anyhow::Result<()> {
    use orbitae_alloc::{AllocStore, TokenHash};
    use std::io::Read;
    let mut raw = [0u8; 32];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut raw)?;
    let token: String = raw.iter().map(|b| format!("{b:02x}")).collect();
    let store = orbitae_alloc::etcd::EtcdStore::connect(etcd, None)
        .await
        .map_err(|e| anyhow::anyhow!("etcd: {e}"))?;
    store
        .add_token(TokenHash::of(&token), roles)
        .await
        .map_err(|e| anyhow::anyhow!("register token: {e}"))?;
    println!("{token}");
    Ok(())
}

#[cfg(not(feature = "etcd"))]
async fn token_add(_: &[String], _: Vec<Role>) -> anyhow::Result<()> {
    anyhow::bail!("built without the `etcd` feature")
}

fn hostname() -> anyhow::Result<String> {
    let raw = std::fs::read_to_string("/etc/hostname")
        .or_else(|_| std::env::var("HOSTNAME"))
        .map_err(|_| anyhow::anyhow!("cannot determine hostname; pass --name"))?;
    Ok(raw.trim().to_owned())
}
