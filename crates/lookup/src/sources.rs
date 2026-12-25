//! The certificate log searches and the address registries, asked over HTTPS.
//!
//! A search of the logs and a question to a registry each have a time budget, which covers the wait
//! for a turn, the DNS lookup of the service and every request. One search runs at a time, and one
//! question to a registry. A dropped call ends its request. [`domain::ct`] and [`domain::rdap`]
//! read the answers.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use domain::ct::{self, MAX_PAGES, Names, Page};
use domain::data::DataError;
use domain::dns::Resolver;
use domain::lookup::{Certificates, Cut, Malformed, Network, SourceError, SourceState};
use domain::net::Policy;
use domain::rdap::{self, Registries};
use https::{CertificateDer, Checked, Client, HttpsError, Limits};
use tokio::sync::{Mutex as Turn, OwnedMutexGuard};
use tokio::task::spawn_blocking;
use tokio::time::{Instant, sleep_until, timeout_at};

/// The most bytes of one answer of a certificate service.
const MAX_CERTIFICATES: u64 = 16 * 1024 * 1024;
/// The most bytes of the answer of a registry.
const MAX_REGISTRY: u64 = 1024 * 1024;

/// The time limits.
#[derive(Debug, Clone, Copy)]
pub struct Times {
    /// The whole of one request to this service. The gateway waits 90 seconds.
    pub budget: Duration,
    /// The most that crt.sh gets of the budget with Cert Spotter on. Alone, it gets all of it.
    pub crtsh: Duration,
    /// The part of the budget that crt.sh leaves to Cert Spotter, which comes after it when it is on.
    pub certspotter: Duration,
    /// One request to a registry.
    pub registry: Duration,
    /// The least time between the starts of two requests to registries.
    pub registry_gap: Duration,
}

impl Default for Times {
    fn default() -> Self {
        Times {
            budget: Duration::from_secs(80),
            crtsh: Duration::from_secs(60),
            certspotter: Duration::from_secs(20),
            registry: Duration::from_secs(10),
            registry_gap: Duration::from_secs(1),
        }
    }
}

/// Where the services are.
#[derive(Debug, Clone)]
pub struct Urls {
    pub crtsh: String,
    pub certspotter: String,
    /// One RDAP service for every address, in place of the built-in tables of the registries.
    pub rdap: Option<String>,
}

impl Default for Urls {
    /// The public services.
    fn default() -> Self {
        Urls {
            crtsh: "https://crt.sh".to_owned(),
            certspotter: "https://api.certspotter.com".to_owned(),
            rdap: None,
        }
    }
}

/// What the service keeps for a run: the zone cuts of its resolver, and the checked addresses of the
/// services here, so that a run looks each of them up once.
#[derive(Debug)]
pub(crate) struct Cache {
    pub(crate) resolver: Resolver,
    hosts: Mutex<HashMap<String, Checked>>,
}

impl Cache {
    pub(crate) fn new(resolver: Resolver) -> Self {
        Cache {
            resolver,
            hosts: Mutex::default(),
        }
    }

    /// No holder of the lock waits for anything.
    fn hosts(&self) -> MutexGuard<'_, HashMap<String, Checked>> {
        self.hosts.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn clear(&self) {
        self.resolver.clear();
        self.hosts().clear();
    }
}

/// The services, and the turns of the requests to them.
#[derive(Debug)]
pub struct Sources {
    client: Client,
    policy: Policy,
    urls: Urls,
    registries: Registries,
    times: Times,
    search: Arc<Turn<()>>,
    /// When the next request to a registry can start. The request that runs holds the lock.
    registry: Arc<Turn<Instant>>,
}

/// The host of an `https` address.
fn host_of(url: &str) -> &str {
    let rest = url.strip_prefix("https://").unwrap_or(url);
    rest.split(['/', ':', '?']).next().unwrap_or(rest)
}

fn reason(error: HttpsError) -> SourceError {
    match error {
        HttpsError::Status(status) => SourceError::Http(status),
        HttpsError::TooLarge => SourceError::TooLarge,
        HttpsError::Timeout => SourceError::Timeout,
        HttpsError::NoAddress | HttpsError::Failed(_) => SourceError::Unavailable,
    }
}

impl Sources {
    /// The services at these addresses. Their certificates must be of the authorities `roots`, and
    /// the policy must allow their IP addresses.
    pub fn new(
        roots: &[CertificateDer<'static>],
        policy: Policy,
        urls: Urls,
    ) -> Result<Self, DataError> {
        let times = Times::default();
        // Each request gets limits of its own.
        let limits = Limits {
            bytes: MAX_CERTIFICATES,
            time: times.budget,
        };
        Ok(Sources {
            client: Client::new(roots, limits),
            policy,
            urls,
            registries: Registries::built_in()?,
            times,
            search: Arc::default(),
            registry: Arc::new(Turn::new(Instant::now())),
        })
    }

    /// Other time limits, for the tests.
    #[cfg(feature = "test-ranges")]
    pub fn with_times(mut self, times: Times) -> Self {
        self.times = times;
        self
    }

    /// Searches crt.sh for the names under the domain, and then Cert Spotter when it is on. The names
    /// found so far come back also when a service fails or the time runs out.
    pub(crate) async fn certificates(
        &self,
        cache: &Cache,
        domain: &str,
        certspotter_on: bool,
    ) -> Certificates {
        let end = Instant::now() + self.times.budget;
        let mut names = Names::new(domain);
        let mut crtsh = Err(SourceError::Timeout);
        let mut certspotter = Err(SourceError::Timeout);
        if let Ok(turn) = timeout_at(end, self.search.clone().lock_owned()).await {
            let mut search = Search {
                sources: self,
                cache,
                domain,
                turn: Arc::new(turn),
                names,
            };
            crtsh = search.crtsh(end, certspotter_on).await;
            if certspotter_on {
                certspotter = search.certspotter(end).await;
            }
            names = search.names;
        }
        let state = |result| match result {
            Ok(truncated) => SourceState::Ok { truncated },
            Err(error) => SourceState::Failed(error),
        };
        Certificates {
            sources: domain::lookup::Sources {
                crtsh: state(crtsh),
                certspotter: if certspotter_on {
                    state(certspotter)
                } else {
                    SourceState::Off
                },
            },
            names: names.into_list(),
        }
    }

    /// Asks the registry of the address for its network and its owner.
    pub(crate) async fn network(
        &self,
        cache: &Cache,
        address: std::net::IpAddr,
    ) -> Result<Network, SourceError> {
        let end = Instant::now() + self.times.budget;
        let base = match &self.urls.rdap {
            Some(base) => base,
            None => self
                .registries
                .base(address)
                .ok_or(SourceError::NoRegistry)?,
        };
        let url = rdap::url(base, address);
        let checked = self.addresses(cache, &url, end).await?;
        let turn = async {
            let turn = self.registry.clone().lock_owned().await;
            sleep_until(*turn).await;
            turn
        };
        let mut turn = timeout_at(end, turn)
            .await
            .map_err(|_| SourceError::Timeout)?;
        let now = Instant::now();
        *turn = now + self.times.registry_gap;
        let limits = Limits {
            bytes: MAX_REGISTRY,
            time: self.times.registry.min(end.saturating_duration_since(now)),
        };
        let found = self.fetch(&url, &checked, limits, turn, rdap::parse_answer);
        let found = found.await;
        if found.is_err() {
            cache.hosts().remove(host_of(&url));
        }
        found
    }

    /// The addresses of the service at `url`: those that the run knows, or those of a lookup.
    async fn addresses(
        &self,
        cache: &Cache,
        url: &str,
        end: Instant,
    ) -> Result<Checked, SourceError> {
        let host = host_of(url);
        if let Some(checked) = cache.hosts().get(host) {
            return Ok(checked.clone());
        }
        let lookup = Checked::resolve(&cache.resolver, self.policy, host);
        let checked = timeout_at(end, lookup)
            .await
            .map_err(|_| SourceError::Timeout)?
            .map_err(reason)?;
        cache.hosts().insert(host.to_owned(), checked.clone());
        Ok(checked)
    }

    /// Sends one request and reads its answer on a blocking thread, which keeps the turn until it
    /// is done, also when the caller has given up. So two searches never read at once. The two
    /// services of one search can, for a short time, when the first one runs out of time.
    async fn fetch<T: Send + 'static>(
        &self,
        url: &str,
        checked: &Checked,
        limits: Limits,
        turn: impl Send + 'static,
        read: impl FnOnce(&[u8]) -> Result<T, Malformed> + Send + 'static,
    ) -> Result<T, SourceError> {
        let end = Instant::now() + limits.time;
        let request = self.client.request(url, checked, limits);
        // Its drop ends the request: at the end of this call, or when the caller drops it.
        let _aborter = request.aborter();
        let work = spawn_blocking(move || {
            let _turn = turn;
            let body = request.send().map_err(reason)?;
            Ok(read(&body)?)
        });
        match timeout_at(end, work).await {
            Ok(Ok(result)) => result,
            // The reader panicked, which no answer can cause.
            Ok(Err(_)) => Err(SourceError::Unavailable),
            Err(_) => Err(SourceError::Timeout),
        }
    }
}

/// A search of the certificate logs that has its turn.
struct Search<'a> {
    sources: &'a Sources,
    cache: &'a Cache,
    domain: &'a str,
    turn: Arc<OwnedMutexGuard<()>>,
    names: Names,
}

impl Search<'_> {
    /// Asks crt.sh, which has one answer. With Cert Spotter on, it gets its share of the time, so that
    /// a slow crt.sh leaves time for Cert Spotter. Alone, it gets all the time that is left.
    async fn crtsh(
        &mut self,
        end: Instant,
        certspotter_on: bool,
    ) -> Result<Option<Cut>, SourceError> {
        let times = self.sources.times;
        let now = Instant::now();
        let left = end.saturating_duration_since(now);
        let share = if certspotter_on {
            left.saturating_sub(times.certspotter).min(times.crtsh)
        } else {
            left
        };
        if share.is_zero() {
            return Err(SourceError::Timeout);
        }
        let end = now + share;
        let url = ct::crtsh_url(&self.sources.urls.crtsh, self.domain);
        let checked = self.sources.addresses(self.cache, &url, end).await?;
        let page = self.page(&url, &checked, end, Names::read_crtsh).await?;
        Ok(page.cut.then_some(Cut::Names))
    }

    /// Asks Cert Spotter page by page, until an empty page or a limit.
    async fn certspotter(&mut self, end: Instant) -> Result<Option<Cut>, SourceError> {
        let base = &self.sources.urls.certspotter;
        let first = ct::certspotter_url(base, self.domain, None);
        let checked = self.sources.addresses(self.cache, &first, end).await?;
        let mut after: Option<String> = None;
        // The first limit reached stays.
        let mut cut = None;
        for number in 1..=MAX_PAGES {
            let url = ct::certspotter_url(base, self.domain, after.as_deref());
            let read = move |names: &mut Names, answer: &[u8]| {
                names.read_certspotter(answer, after.as_deref())
            };
            let page = match self.page(&url, &checked, end, read).await {
                Err(SourceError::TooLarge) if number > 1 => return Ok(cut.or(Some(Cut::Bytes))),
                page => page?,
            };
            cut = cut.or(page.cut.then_some(Cut::Names));
            if page.next.is_none() {
                return Ok(cut);
            }
            after = page.next;
        }
        Ok(cut.or(Some(Cut::Pages)))
    }

    /// Asks for one answer and adds its names. A failure adds none, and the run looks the service up
    /// again for its next request.
    async fn page(
        &mut self,
        url: &str,
        checked: &Checked,
        end: Instant,
        read: impl FnOnce(&mut Names, &[u8]) -> Result<Page, Malformed> + Send + 'static,
    ) -> Result<Page, SourceError> {
        let limits = Limits {
            bytes: MAX_CERTIFICATES,
            time: end.saturating_duration_since(Instant::now()),
        };
        // The thread works on a copy, because it can still run when this call has ended.
        let mut names = self.names.clone();
        let read = move |answer: &[u8]| read(&mut names, answer).map(|page| (names, page));
        let turn = self.turn.clone();
        match self.sources.fetch(url, checked, limits, turn, read).await {
            Ok((names, page)) => {
                self.names = names;
                Ok(page)
            }
            Err(error) => {
                self.cache.hosts().remove(host_of(url));
                Err(error)
            }
        }
    }
}
