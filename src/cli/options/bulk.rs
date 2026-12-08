//! Commands triggering events for all CAs.

use std::num::NonZeroUsize;
use crate::api;
use crate::cli::client::KrillClient;
use crate::cli::report::Report;
use crate::commons::httpclient;


//------------ Command -------------------------------------------------------

#[derive(clap::Subcommand)]
pub enum Command {
    /// Force all CAs to ask their parents for updated certificates
    Refresh(Refresh),

    /// Force all CAs to create new objects if needed (in which case they
    /// will also sync)
    Publish(Publish),

    /// Force all CAs to sync with their repo server
    Sync(SyncRepo),

    /// Archive commands for all CAs
    Archive(Archive),
}

impl Command {
    pub async fn run(self, client: &KrillClient) -> Report {
        match self {
            Self::Refresh(cmd) => cmd.run(client).await.into(),
            Self::Publish(cmd) => cmd.run(client).await.into(),
            Self::Sync(cmd) => cmd.run(client).await.into(),
            Self::Archive(cmd) => cmd.run(client).await.into(),
        }
    }
}


//------------ Refresh -------------------------------------------------------

#[derive(clap::Parser)]
pub struct Refresh;

impl Refresh {
    pub async fn run(
        self, client: &KrillClient
    ) -> Result<api::status::Success, httpclient::Error> {
        client.bulk_sync_parents().await
    }
}


//------------ Publish -------------------------------------------------------

#[derive(clap::Parser)]
pub struct Publish;

impl Publish {
    pub async fn run(
        self, client: &KrillClient
    ) -> Result<api::status::Success, httpclient::Error> {
        client.bulk_publish().await
    }
}


//------------ SyncRepo ------------------------------------------------------

#[derive(clap::Parser)]
pub struct SyncRepo;

impl SyncRepo {
    pub async fn run(
        self, client: &KrillClient
    ) -> Result<api::status::Success, httpclient::Error> {
        client.bulk_sync_repo().await
    }
}


//------------ Archive -------------------------------------------------------

#[derive(clap::Parser)]
pub struct Archive {
    /// The maximum number of commands per archive file.
    #[arg(long, short)]
    pub limit: NonZeroUsize,
}

impl Archive {
    pub async fn run(
        self, client: &KrillClient
    ) -> Result<api::status::Success, httpclient::Error> {
        client.bulk_archive_cas(
            api::ca::ArchiveCaCommands { limit: self.limit }
        ).await
    }
}

