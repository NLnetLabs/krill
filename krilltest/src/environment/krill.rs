//! Controlling Krill server instances.
#![allow(unused)]

use crate::environment::prefix_process_output;
use crate::utils::fmt::WriteOrPanic;

use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::{self, Stdio};

use indoc::writedoc;
use krill::cli::client::{KrillClient, ServerUri};
use nix::libc::FAN_RESPONSE_INFO_AUDIT_RULE;
use rpki::uri::{self, Https, Rsync};

//------------ KrillServer ---------------------------------------------------

/// A single Krill server instance.
pub struct KrillServer {
    /// Location of the Krill binary.
    krill_bin: PathBuf,

    /// The directory where the server keeps all its stuff.
    server_dir: PathBuf,

    /// The listen address for the server.
    private_listen: (IpAddr, u16),

    /// The listen address for the nginx proxy in front of Krill.
    ///
    /// When Krill advertizes itself to the outside world, for example in a
    /// TAL file, it needs to mention this address, not its own address.
    public_listen: (IpAddr, u16),

    /// Whether or not this Krill instance should act as a testbed.
    ///
    /// A testbed is a combined RPKI trust anchor and publication server.
    is_testbed: bool,

    /// The Krill process if it is running.
    process: Option<process::Child>,

    /// A user supplied friendly name.
    name: String,
}

impl KrillServer {
    /// Creates and configures a new Krill server.
    pub fn new<T: ToString>(
        name: T,
        krill_bin: PathBuf,
        server_dir: PathBuf,
        private_listen: (IpAddr, u16),
        public_listen: (IpAddr, u16),
        is_testbed: bool,
    ) -> Self {
        let mut res = Self {
            krill_bin,
            server_dir,
            private_listen,
            public_listen,
            is_testbed,
            process: None,
            name: name.to_string(),
        };
        fs::create_dir_all(&res.server_dir).unwrap();
        res.make_conf();
        res.start();
        res
    }
}

/// # Paths and URLs
impl KrillServer {
    /// Returns the path to the Krill config file.
    pub fn config_path(&self) -> PathBuf {
        self.server_dir.join("krill.conf")
    }

    /// Returns the Krill TLS keys directory.
    pub fn tls_keys_dir(&self) -> PathBuf {
        self.server_dir.join("data/tls")
    }

    /// Returns the Krill repo directory.
    pub fn repo_dir(&self) -> PathBuf {
        self.server_dir.join("data/repo")
    }

    /// Returns the PID file path.
    pub fn pid_file(&self) -> PathBuf {
        self.server_dir.join("krill.pid")
    }

    /// Returns the UNIX socket path.
    pub fn unix_socket(&self) -> PathBuf {
        self.server_dir.join("krill.sock")
    }

    /// Returns the IP address and port on which Krill listens.
    pub fn private_listen(&self) -> (IpAddr, u16) {
        self.private_listen
    }

    /// Returns the public IP address and port on which Krill expects to be
    /// reachable.
    pub fn public_listen(&self) -> (IpAddr, u16) {
        self.public_listen
    }

    /// Returns the base URL at which Krill can be contacted by clients.
    ///
    /// If Krill is fronted by a proxy like nginx this will point to the
    /// proxy rather than to Krill itself.
    pub fn service_uri(&self) -> String {
        format!("https://{}:{}/", self.public_listen.0, self.public_listen.1)
    }

    /// Returns the URI to which a Krill API client can connect.
    pub fn server_api_uri(&self) -> ServerUri {
        ServerUri::try_from(format!(
            "unix://{}",
            self.unix_socket().display()
        ))
        .unwrap()
    }

    pub fn rsync_uri(&self) -> uri::Rsync {
        uri::Rsync::from_string(format!(
            "rsync://{}/repo/",
            self.private_listen.0
        ))
        .unwrap()
    }

    pub fn rrdp_base_uri(&self) -> uri::Https {
        uri::Https::from_string(format!("{}rrdp/", self.service_uri()))
            .unwrap()
    }

    /// Returns the public URL at which the Trust Anchor Locator can be found.
    pub fn tal_url(&self) -> String {
        format!("{}ta/ta.tal", self.service_uri())
    }

    pub fn make_client(&self) -> KrillClient {
        KrillClient::new(self.server_api_uri(), None).unwrap()
    }

    /// Stop the running Krill instance and cleanup any persisted state.
    ///
    /// Cleanup is not done as part of the Drop impl because on test failure
    /// we may want to inspect the persisted data.
    pub fn stop_and_cleanup(self) {
        // We can't move server_dir out of self as struct fields must remain
        // available to the Drop impl so clone it instead.
        let server_dir = self.server_dir.clone();

        // Stop any running Krill process by dropping the instance.
        drop(self);

        // Cleanup any persisted data.
        fs::remove_dir_all(server_dir).unwrap();
    }
}

/// # Setup
impl KrillServer {
    /// Creates the Krill config.
    fn make_conf(&self) {
        let mut conf = File::create(self.config_path()).unwrap();

        // Create string representations of configuration values.
        let service_uri = self.service_uri();
        let storage_uri =
            format!("memory://{}", hex::encode(rand::random::<[u8; 8]>()));
        // tls_keys_dir, repo_dir and pid_file must be set because we are
        // using an in-memory storage URI. defaults/krill.conf notes that
        // repo_dir will no longer be required "when issues #1092 and #1093
        // are implemented".
        let tls_keys_dir = self.tls_keys_dir().display().to_string();
        let repo_dir = self.repo_dir().display().to_string();
        let pid_file = self.pid_file().display().to_string();
        let unix_socket = self.unix_socket().display().to_string();
        let addr = self.private_listen.0;
        let port = self.private_listen.1;

        let curr_user = nix::unistd::User::from_uid(nix::unistd::getuid())
            .unwrap()
            .unwrap()
            .name;
        println!(
            "Authorizing current user '{curr_user}' to use the Krill UNIX socket API as admin"
        );

        // Write the Krill config file using the strings we just created.
        writedoc!(
            conf,
            r#"
                storage_uri = "{storage_uri}"
                tls_keys_dir = "{tls_keys_dir}"
                repo_dir = "{repo_dir}"
                pid_file = "{pid_file}"
                admin_token = "xxx"
                log_type = "stderr"
                log_level = "info"
                ip = "{addr}"
                port = {port}
                bgp_riswhois_enabled = false
                post_protocol_msg_timeout_seconds = 10
                unix_socket = "{unix_socket}"
                service_uri = "{service_uri}"

                [unix_users]
                {curr_user} = "admin"
            "#
        );

        if self.is_testbed {
            // A note about rsync: we have to configure Krill with an rsync
            // URI, but Krill itself is not capable of acting as an rsync
            // server. In the rsync URIs below no port number is specified,
            // thus multiple Krill instances created with is_testbed = true
            // would refer to the same rsync server. However at the time of
            // writing there is no rsync server in our test setup and RPs are
            // expected to use RRDP rather than rsync, i.e. these URIs have to
            // be specified but will not be used.
            let rsync_jail = self.rsync_uri();
            let rrdp_base_uri = self.rrdp_base_uri();
            let ta_aia =
                format!("rsync://{}/ta/ta.cer", self.private_listen.0);
            let ta_uri = format!("{}ta/ta.cer", self.service_uri());

            writedoc!(
                conf,
                r#"
                    [testbed]
                    rrdp_base_uri = "{rrdp_base_uri}"
                    rsync_jail = "{rsync_jail}"
                    ta_aia = "{ta_aia}"
                    ta_uri = "{ta_uri}"
                "#
            );
        }
    }

    /// Starts Krill.
    pub fn start(&mut self) {
        println!(
            "Attempting to start Krill using binary '{}'",
            self.krill_bin.display()
        );
        let mut process = process::Command::new(&self.krill_bin)
            .args([
                // Tell Krill where to find its config file.
                "-c",
                &self.config_path().display().to_string(),
            ])
            // Enable test mode to avoid error "Invalid CSR received: MUST use hostnames in URIs for certificate requests"
            .env("KRILL_TEST", "1")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();

        prefix_process_output(&self.name, &mut process);

        self.process = Some(process);
    }

    pub fn stop(&mut self) {
        if let Some(mut child) = self.process.take() {
            child.kill().unwrap();
        }
    }

    pub fn restart(&mut self) {
        self.start();
    }
}

impl Drop for KrillServer {
    fn drop(&mut self) {
        if let Some(mut child) = self.process.take() {
            if let Err(err) = nix::sys::signal::kill(
                nix::unistd::Pid::from_raw(child.id() as i32),
                nix::sys::signal::SIGTERM,
            ) {
                eprintln!("Failed to kill Krill: {err}");
            }
            if let Err(err) = child.wait() {
                eprintln!("Failed to wait for Krill: {err}");
            }
        }
    }
}
