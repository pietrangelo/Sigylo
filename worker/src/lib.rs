//! # Sigylo relay (Cloudflare Worker)
//!
//! A blind relay: it receives envelopes that were sealed in the browser and
//! hands them, via the Custody use cases, to Sigylo's own vault: one Durable
//! Object in the EU ([`SigyloVault`](runtime::SigyloVault)) keeps the records,
//! and R2 the sealed bytes, payloads and chunks of files alike.
//! It never sees a key or a plaintext and logs neither ids nor payloads.
//! The static web client is served by Workers Static Assets on the same
//! origin, so the browser never talks to a third party.
//!
//! Accounts use OPAQUE through the Access use cases: the relay's OPAQUE keys
//! come from the Worker secret `OPAQUE_SERVER_SEED` (32 bytes, base64url),
//! accounts, keyrings and sessions live in a Durable Object of their own in
//! the EU ([`SigyloAccounts`](runtime::SigyloAccounts)), and logins and
//! registrations are throttled per account and budget by the
//! `LOGIN_LIMITER` binding and that object. When `OPAQUE_CANARY` is set,
//! accounts answer only if the secret is the one it names.
#![forbid(unsafe_code)]

pub mod api;

#[cfg(target_arch = "wasm32")]
mod runtime {
    use std::cell::Cell;
    use std::rc::Rc;
    use std::time::Duration;

    use access::{AccessError, AccountId, AccountStore, Budget, Gatekeeper, Throttle, UnixTime};
    use access_adapters::{OpaqueKeys, RandomTokens, throttle_bucket};
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};

    use custody::{Custodian, CustodyError, ObjectName, Vault};
    use custody_adapters::{R2ChunkStore, RandomIds, Sha256TokenDigest};
    use vault::{AccountLedger, LedgerVault, RemoteAccounts, RemoteVault, Scratch, VaultThrottle};
    use vault_adapters::{
        ACCOUNTS_BINDING, ACCOUNTS_NAME, DurableKv, DurableLink, Placement, R2Payloads, VAULT_BINDING, WorkerClock,
        after_reply,
    };
    use worker::wasm_bindgen::{JsValue, prelude::wasm_bindgen};
    use worker::{Context, DurableObject, Env, Method, Request, Response, Result, State, durable_object, event};
    use zeroize::Zeroizing;

    use crate::api::{self, AccountCommand, ApiError, Command, Route};

    /// The R2 bucket that holds the sealed chunks of files.
    fn chunk_store(env: &Env) -> Result<R2ChunkStore> {
        Ok(R2ChunkStore::new(env.bucket("CHUNKS")?))
    }

    /// The one way a reply of the API leaves.
    fn guarded(mut response: Response, content_type: &str) -> Result<Response> {
        let headers = response.headers_mut();
        headers.set("Content-Type", content_type)?;
        for (name, value) in api::HEADERS {
            headers.set(name, value)?;
        }
        Ok(response)
    }

    fn respond(status: u16, body: String) -> Result<Response> {
        guarded(Response::ok(body)?.with_status(status), "application/json")
    }

    fn fail(error: ApiError) -> Result<Response> {
        respond(error.status(), error.body())
    }

    /// What a use case answers: JSON, or the raw bytes of a chunk.
    enum Reply {
        Json(u16, String),
        Chunk(Vec<u8>),
    }

    fn reply(reply: Reply) -> Result<Response> {
        match reply {
            Reply::Json(status, body) => respond(status, body),
            Reply::Chunk(bytes) => guarded(Response::from_bytes(bytes)?, "application/octet-stream"),
        }
    }

    async fn rate_limited(env: &Env, req: &Request, route: &Route) -> bool {
        // The client address is used in memory for throttling and never stored.
        // Writes and reads have their own allowance, so fetching a request does
        // not eat into the allowance for answering it.
        let write = req.method() == Method::Post;
        let binding = if write { "WRITE_LIMITER" } else { "READ_LIMITER" };
        let Ok(limiter) = env.rate_limiter(binding) else { return api::throttled(route, None) };
        let address = req.headers().get("CF-Connecting-IP").ok().flatten().unwrap_or_default();
        if api::throttled(route, limiter.limit(api::limiter_key(&address)).await.ok().map(|o| o.success)) {
            return true;
        }
        // Calls from IPv6 also spend their /48's allowance, writes and reads
        // apart, with the same failure policy as the first.
        let Some(network) = api::network_key(&address) else { return false };
        let Ok(limiter) = env.rate_limiter(api::network_binding(write)) else { return api::throttled(route, None) };
        api::throttled(route, limiter.limit(network).await.ok().map(|o| o.success))
    }

    /// Login and registration attempts per account and budget in Cloudflare's
    /// memory, keyed by a prefix of the budget's bucket. Its count is per
    /// Cloudflare location, so it only spares the accounts object the
    /// obvious floods. Fails closed: without a working limiter, no guessing.
    struct LoginLimiter<'a>(&'a Env);

    impl Throttle for LoginLimiter<'_> {
        async fn admit(&self, account: &AccountId, budget: &Budget) -> bool {
            let Ok(limiter) = self.0.rate_limiter(api::LOGIN_BINDING) else { return false };
            let key: String = throttle_bucket(account, budget)[..16].iter().map(|b| format!("{b:02x}")).collect();
            limiter.limit(key).await.map(|o| o.success).unwrap_or(false)
        }
    }

    fn opaque_keys(env: &Env) -> std::result::Result<OpaqueKeys, AccessError> {
        // Straight from the JS string into the one `String` that is wiped:
        // `to_string()` would go through `Display`, whose own copy is never wiped.
        let binding = env.secret("OPAQUE_SERVER_SEED").map_err(|_| AccessError::NotConfigured)?;
        let secret = Zeroizing::new(binding.as_ref().as_string().ok_or(AccessError::NotConfigured)?);
        let seed = Zeroizing::new(URL_SAFE_NO_PAD.decode(secret.trim()).map_err(|_| AccessError::NotConfigured)?);
        OpaqueKeys::from_seed(&seed)
    }

    /// The relay's clock, which dates device passes.
    fn now() -> UnixTime {
        UnixTime((worker::Date::now().as_millis() / 1000) as i64)
    }

    async fn account(command: AccountCommand, env: &Env) -> std::result::Result<Reply, ApiError> {
        let keys = opaque_keys(env)?;
        let canary = keys.canary();
        // The canary always reports the live secret, so the deploy can compare it.
        if let AccountCommand::Canary = command {
            return Ok(Reply::Json(200, api::canary_body(&canary)));
        }
        let expected = env.var("OPAQUE_CANARY").ok().map(|v| v.to_string());
        api::check_canary(expected.as_deref(), &canary)?;
        let accounts = remote_accounts(env)?;
        let digest = keys.session_digest();
        let passes = keys.passes(now());
        // The binding is a cheap first filter; the accounts object holds the one global count.
        let throttle =
            (LoginLimiter(env), VaultThrottle::new(&accounts, api::LOGIN_ATTEMPTS_PER_MINUTE, throttle_bucket));
        let gatekeeper = Gatekeeper::new(keys, &accounts, RandomTokens, digest, throttle, passes);
        Ok(match command {
            AccountCommand::RegisterStart(username, request) => Reply::Json(
                200,
                api::registration_response_body(&gatekeeper.registration_response(&username, &request).await?),
            ),
            AccountCommand::RegisterFinish(username, record) => {
                gatekeeper.register(&username, &record).await?;
                Reply::Json(201, "{}".into())
            }
            AccountCommand::LoginStart(username, request, pass) => Reply::Json(
                200,
                api::login_challenge_body(&gatekeeper.begin_login(&username, &request, pass.as_ref()).await?),
            ),
            AccountCommand::LoginFinish(handle, finalization) => {
                Reply::Json(200, api::session_body(&gatekeeper.finish_login(&handle, &finalization).await?))
            }
            AccountCommand::Logout(token) => {
                gatekeeper.sign_out(&token).await?;
                Reply::Json(200, "{}".into())
            }
            AccountCommand::ReadKeyring(token) => {
                Reply::Json(200, api::keyring_body(&gatekeeper.keyring(&token).await?))
            }
            AccountCommand::StoreKeyring(token, keyring, expected) => {
                Reply::Json(200, api::version_body(gatekeeper.store_keyring(&token, &keyring, expected).await?))
            }
            AccountCommand::Close(token) => {
                gatekeeper.close_account(&token).await?;
                Reply::Json(200, "{}".into())
            }
            AccountCommand::LogoutEverywhere(token) => {
                gatekeeper.sign_out_everywhere(&token).await?;
                Reply::Json(200, "{}".into())
            }
            AccountCommand::Canary => Reply::Json(200, api::canary_body(&canary)),
        })
    }

    async fn execute(command: Command, env: &Env, ctx: &Context) -> std::result::Result<Reply, ApiError> {
        match command {
            Command::Account(command) => account(command, env).await,
            custody => safekeeping(custody, env, ctx).await,
        }
    }

    /// Where the Durable Objects live: in the EU. `VAULT_PLACEMENT = "local"`
    /// exists only for `wrangler dev`, whose runtime has no jurisdictions.
    fn placement(env: &Env) -> Placement {
        let local = env.var("VAULT_PLACEMENT").is_ok_and(|v| v.to_string() == "local");
        if local { Placement::Local } else { Placement::Jurisdiction }
    }

    /// The vault in its Durable Object.
    fn remote_vault(env: &Env) -> std::result::Result<RemoteVault<DurableLink>, CustodyError> {
        DurableLink::new(env, VAULT_BINDING, placement(env))
            .map(RemoteVault::new)
            .map_err(|_| CustodyError::VaultUnavailable)
    }

    /// The accounts in their Durable Object, which counts attempts under the
    /// same buckets as `LOGIN_LIMITER`.
    fn remote_accounts(env: &Env) -> std::result::Result<RemoteAccounts<DurableLink>, AccessError> {
        DurableLink::named(env, ACCOUNTS_BINDING, ACCOUNTS_NAME, placement(env))
            .map(|link| RemoteAccounts::new(link, throttle_bucket))
            .map_err(|_| AccessError::StoreUnavailable)
    }

    type RelayCustodian = Custodian<RemoteVault<DurableLink>, R2ChunkStore, Sha256TokenDigest, RandomIds>;

    fn custodian(env: &Env) -> std::result::Result<RelayCustodian, CustodyError> {
        let store = chunk_store(env).map_err(|_| CustodyError::VaultUnavailable)?;
        Ok(Custodian::new(remote_vault(env)?, store, Sha256TokenDigest, RandomIds))
    }

    async fn safekeeping(command: Command, env: &Env, ctx: &Context) -> std::result::Result<Reply, ApiError> {
        let (reply, burned) = keep(command, &custodian(env)?).await?;
        if let Some(object) = burned {
            // A burned chunk leaves R2 once its reply is on its way, not
            // before: the reply waits for nothing it does not need. If this
            // never runs, the object waits in the garbage for the cron.
            let env = env.clone();
            let _ = ctx.as_ref().wait_until(&after_reply(async move {
                if let Ok(custodian) = custodian(&env) {
                    custodian.discard(&[object]).await;
                }
            }));
        }
        Ok(reply)
    }

    /// Runs a custody command; with the reply comes the object of a chunk it
    /// burned, for the caller to delete once the reply is out.
    async fn keep<V: Vault>(
        command: Command,
        custodian: &Custodian<V, R2ChunkStore, Sha256TokenDigest, RandomIds>,
    ) -> std::result::Result<(Reply, Option<ObjectName>), ApiError> {
        let reply = match command {
            Command::Deposit(cmd) => {
                let revocation = cmd.revocation.as_ref();
                let receipt = match cmd.chunks {
                    Some(chunks) => {
                        custodian.deposit_file(cmd.payload, chunks, cmd.retention, cmd.lifetime, revocation).await?
                    }
                    None => custodian.deposit(cmd.payload, cmd.retention, cmd.lifetime, revocation).await?,
                };
                Reply::Json(201, api::receipt_body(receipt))
            }
            Command::Open(id) => Reply::Json(200, api::opened_body(custodian.open(&id).await?)),
            Command::Revoke(id, token) => {
                custodian.revoke(&id, &token).await?;
                Reply::Json(200, "{}".into())
            }
            Command::PutChunk(id, index, chunk) => {
                custodian.put_chunk(&id, index, chunk).await?;
                Reply::Json(201, "{}".into())
            }
            Command::OpenChunk(id, index, claim) => {
                let released = custodian.release_chunk(&id, index, claim.as_ref()).await?;
                return Ok((Reply::Chunk(released.chunk.into_bytes()), released.burned));
            }
            Command::PostRequest(cmd) => Reply::Json(
                201,
                api::request_receipt_body(custodian.post_request(cmd.recipient_key, cmd.lifetime).await?),
            ),
            Command::FetchRequest(id) => {
                Reply::Json(200, api::posted_request_body(custodian.fetch_request(&id).await?))
            }
            // The receipt names the inbox, where the sender uploads a file's chunks.
            Command::AnswerRequest(id, answer) => {
                Reply::Json(201, api::receipt_body(custodian.answer_request(id, answer).await?))
            }
            Command::Account(_) => return Err(ApiError::NotFound),
        };
        Ok((reply, None))
    }

    /// Sigylo's vault: one Durable Object (in the EU, by name, see
    /// `vault_adapters::DurableLink`) that runs every [`vault::Call`] on its
    /// own storage, one atomic step at a time, with the sealed bytes in R2.
    /// Only this Worker can reach it, through its binding.
    #[durable_object(fetch)]
    pub struct SigyloVault {
        state: State,
        env: Env,
    }

    impl core::fmt::Debug for SigyloVault {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str("SigyloVault")
        }
    }

    impl DurableObject for SigyloVault {
        fn new(state: State, env: Env) -> Self {
            Self { state, env }
        }

        async fn fetch(&self, mut req: Request) -> Result<Response> {
            if req.method() != Method::Post {
                return Response::error("", 405);
            }
            let call = req.bytes().await?;
            let payloads = R2Payloads::new(self.env.bucket("CHUNKS")?);
            let vault = Rc::new(LedgerVault::new(DurableKv::new(&self.state), payloads, RandomIds, WorkerClock));
            let reply = vault::serve(&*vault, &call).await;
            // What an open burned leaves R2 once the reply is on its way
            // (the output gate still holds the reply until the burn is
            // durable); if the object restarts first, the cron collects it.
            let later = Rc::clone(&vault);
            let _ = self.state.as_raw().wait_until(&after_reply(async move { later.settle().await }));
            Response::from_bytes(reply)
        }
    }

    /// Sigylo's accounts: one Durable Object of its own class (in the EU, by
    /// name, see `vault_adapters::DurableLink::named`) that runs every
    /// [`vault::AccountCall`] on its own storage, one synchronous step at a
    /// time. Logins in progress and attempt counters live only in its
    /// memory ([`Scratch`]), never on disk, and the object stays awake
    /// while that memory holds any (see [`api::stay_awake_until`]). Only this
    /// Worker can reach it, through its binding, and only with a POST to `/call`.
    #[durable_object(fetch)]
    pub struct SigyloAccounts {
        state: State,
        scratch: Scratch,
        /// Until when a pending timer keeps the object awake.
        awake_until: Cell<i64>,
    }

    impl core::fmt::Debug for SigyloAccounts {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str("SigyloAccounts")
        }
    }

    impl DurableObject for SigyloAccounts {
        fn new(state: State, _env: Env) -> Self {
            Self { state, scratch: Scratch::default(), awake_until: Cell::new(0) }
        }

        async fn fetch(&self, mut req: Request) -> Result<Response> {
            if let Err(error) = api::accounts_door(req.method().as_ref(), &req.path()) {
                return Response::error("", error.status());
            }
            let call = req.bytes().await?;
            // From here to the reply nothing awaits: one call, one step.
            let ledger = AccountLedger::new(DurableKv::new(&self.state), &self.scratch, WorkerClock);
            let reply = vault::serve_accounts(&ledger, &call);
            self.stay_awake();
            Response::from_bytes(reply)
        }
    }

    impl SigyloAccounts {
        /// Keeps the object in memory while its memory holds an attempt
        /// counter or a parked login: a pending timer passed to `waitUntil`
        /// stops Cloudflare from putting an idle object to sleep, which
        /// would forget them. It writes nothing.
        fn stay_awake(&self) {
            let now = now().0;
            let holds_until = self.scratch.holds_until().ok().flatten().map(|until| until.0);
            let Some(until) = api::stay_awake_until(holds_until, self.awake_until.get(), now) else { return };
            self.awake_until.set(until);
            // A chain of timers, each started when the one before fires: one
            // pending operation keeps the object awake 15 minutes at most.
            let mut left = u64::try_from(until.saturating_sub(now)).unwrap_or(0);
            self.state.wait_until(async move {
                while left > 0 {
                    let step = left.min(api::AWAKE_STEP_SECONDS);
                    worker::Delay::from(Duration::from_secs(step)).await;
                    left -= step;
                }
            });
        }
    }

    #[event(fetch)]
    async fn fetch(mut req: Request, env: Env, ctx: Context) -> Result<Response> {
        if !api::is_call(&req.path()) {
            let mut page = guarded(Response::ok(api::NOT_FOUND_PAGE)?.with_status(404), "text/html; charset=utf-8")?;
            page.headers_mut().set("Content-Security-Policy", api::NOT_FOUND_POLICY)?;
            return Ok(page);
        }
        // As the client wrote it: the wrapper's `method()` says GET for any
        // method it does not know.
        let method = req.inner().method();
        let route = match api::route(&method, &req.path()) {
            Ok(route) => route,
            Err(error) => return fail(error),
        };
        let own_origin = req.url()?.origin().ascii_serialization();
        let headers = req.headers();
        let (origin, fetch_site) = (headers.get("Origin")?, headers.get("Sec-Fetch-Site")?);
        if let Err(error) = api::check_origin(origin.as_deref(), fetch_site.as_deref(), &own_origin) {
            return fail(error);
        }
        // Every call costs a Durable Object request, reads included: all of them are throttled.
        if rate_limited(&env, &req, &route).await {
            return respond(429, r#"{"error":"RateLimited"}"#.into());
        }
        // A body is read only where the route takes one, and only once its
        // declared length fits.
        let body = if route.takes_body() {
            if let Err(error) = api::check_declared_length(&route, req.headers().get("Content-Length")?.as_deref()) {
                return fail(error);
            }
            let Ok(body) = req.bytes().await else { return fail(ApiError::IncompleteBody) };
            body
        } else {
            Vec::new()
        };
        if body.len() > route.max_body_len() {
            return fail(ApiError::BodyTooLarge);
        }
        let bearer = req.headers().get("Authorization")?;
        let command = match api::command(route, &body, bearer.as_deref()) {
            Ok(command) => command,
            Err(error) => return fail(error),
        };
        match execute(command, &env, &ctx).await {
            Ok(answer) => reply(answer),
            Err(error) => fail(error),
        }
    }

    /// Runs the vault's chores: expired records go first, so their objects
    /// join this round's garbage, then the garbage leaves R2, batch after
    /// batch, within a few rounds and seconds (the work waits on the vault
    /// and R2, and stays inside the free plan's CPU allowance). The second
    /// runs whatever the first said.
    async fn chores(custodian: &RelayCustodian) -> std::result::Result<(), CustodyError> {
        let purged = custodian.purge_expired().await;
        let deadline = worker::Date::now().as_millis() + api::GARBAGE_MILLIS;
        let mut rounds = 1;
        let collected = custodian
            .collect_garbage(|| {
                rounds += 1;
                rounds <= api::GARBAGE_ROUNDS && worker::Date::now().as_millis() < deadline
            })
            .await;
        purged.and(collected).map(drop)
    }

    async fn custody_chores(env: &Env) -> std::result::Result<(), CustodyError> {
        chores(&custodian(env)?).await
    }

    /// Expired sessions, and logins and counters left in the object's memory.
    async fn account_chores(env: &Env) -> std::result::Result<(), AccessError> {
        remote_accounts(env)?.purge_expired().await.map(drop)
    }

    /// The cron. Every chore runs; if any failed the run fails, which is how
    /// Cloudflare shows the owner that deletions are not happening. It says
    /// nothing else: no name, no id, no count.
    ///
    /// Exported by hand because `#[event(scheduled)]` reports success
    /// whatever happens.
    #[wasm_bindgen(
        wasm_bindgen = ::worker::wasm_bindgen,
        wasm_bindgen_futures = ::worker::wasm_bindgen_futures,
        js_sys = ::worker::js_sys
    )]
    pub async fn scheduled(_event: JsValue, env: Env, _ctx: JsValue) -> std::result::Result<(), JsValue> {
        let custody = custody_chores(&env).await;
        let accounts = account_chores(&env).await;
        if custody.is_ok() && accounts.is_ok() { Ok(()) } else { Err(JsValue::from_str("clean-up failed")) }
    }
}
