<img src="docs/icon.png" width="86" align="right" alt="A mint signal meeting a coral stop bar">

# luluctl

Find out which app [LuLu](https://objective-see.org/products/lulu.html) blocked, inspect the first connection and decide what happens next from a terminal. The local monitor groups repeats and keeps an incident history. An agent, a decision model and Slack are independent options.

**Unofficial · 0.16.1 · GPL-3.0-only · rule changes off by default**

Install through [Homebrew](#homebrew--experimental-source-install) or build from the release tag. Both use the same CLI, local review queue and supervised monitor. An upgrade from 0.3.1 does not grant admin access, enroll a model, enable shell hooks or configure Slack. The writer is experimental. Its fixture tests do not establish live firewall enforcement. Use a disposable test Mac before rolling out unattended changes.

### What an allow changes

A scoped rule applies to an executable, destination and port. Applying it can briefly interrupt filtering while LuLu restarts. The monitor never edits LuLu’s global lists. In 4.6.0 a [local list reloads on the next matching check](https://github.com/objective-see/LuLu/blob/v4.6.0/LuLu/Extension/BlockOrAllowList.m#L274-L305) and has no port filter. In normal mode the [global block list, then the allow list, take precedence over app rules](https://github.com/objective-see/LuLu/blob/v4.6.0/LuLu/Extension/FilterDataProvider.m#L539-L614). A global allow can therefore override an app-specific manual block. Check existing lists when investigating unexpected results.

## Local setup

Use macOS 26+, the current Command Line Tools, Python 3.11+ and a separate LuLu installation. Put `~/.local/bin` on PATH. The optional Slack SDK must be installed in the build interpreter **before installation**. See [Slack setup](#optional-slack-delivery).

```sh
git clone --branch v0.16.1 https://github.com/jaeiclee/luluctl.git
cd luluctl
make test
make install
luluctl setup
luluctl doctor
luluctl notifications enable
make start
luluctl events status
luluctl review list
```

`setup` checks the bundle, writer match, selected route and missing optional dependencies without contacting any service. `make start` creates one login job. For a foreground session run `luluctl monitor` instead. Keep only one monitor active. Standard monitoring never grants administrator access.

### Enable rule changes separately

Only LuLu **4.6.0**, its default profile, passive mode set to block and save rules, no block mode, profiles or block list. The CLI checks these settings and never changes them. The LuLu GUI and signed extension must be running. A normal prompt-mode or differently configured installation can still use monitoring.

1. Read [the writer](src/rule_writer.py) and [provisioning code](src/permissions.py). Decide whether to trust this entire login account with the operations described below.
2. Run the following as your login user. Type `INSTALL` only if you accept the grant. macOS sudo authenticates the installation.
3. Check for a fresh incident after arming. Existing incidents cannot become new grants.

```sh
luluctl permissions install
luluctl permissions status
luluctl repair check
luluctl repair arm
luluctl repair status
```

**Account-level trust.** The installer copies one standalone script to `/private/var/db/luluctl/writer`. It installs a validated, UID-specific `/private/etc/sudoers.d/luluctl` entry for that root-owned executable with zero command-line arguments. It runs the system Python in isolated mode. No interpreter, user-writable script or shell gets blanket sudo rights. The script accepts bounded JSON on stdin. It reconstructs changes from the current default archive by UUID or same-formula version pair. It checks the archive hashes, signed extension PID, batch limit and an independent restart limit of one per 10 seconds and three per rolling minute. There is no arbitrary file, process or reload operation.

**Any process running as this user can call the helper directly** while that grant exists, including outside the monitor's approval, signature, package provenance and model checks. Do not provision it on a shared or untrusted account. Arming controls the coordinator. Only removing the grant revokes that system permission. Provision only from a trusted installation. Check `permissions status` after an upgrade and repeat installation if the bytes changed.

### Decide from the CLI

Use the short or full ID from `review list`. The examples show alternative decisions on an open question.

```sh
luluctl review show ab12cd34 --names
luluctl review decide ab12cd34 investigate
luluctl review decide ab12cd34 keep
luluctl review decide ab12cd34 dismiss
luluctl review remembered
luluctl review forget ab12cd34
```

`keep` remembers the matching scope. `dismiss` closes just this incident. `investigate` leaves it open. All three leave the firewall unchanged. The following commands produce a **preview**. Use `allow` for a new permanent signed identity, host and port permission. Use `restore` to disable one redundant passive deny within a previously approved scope.

```sh
luluctl review decide ab12cd34 allow
luluctl review decide ab12cd34 restore
# After checking the app, destination, expiry and restart warning, use the same action.
luluctl review decide ab12cd34 allow --confirm TOKEN_FROM_PREVIEW
luluctl repair status
```

The token binds the first connection, active configuration, original archive, process and proposed action. A changed or closed incident requires fresh verification. The token prevents accidental mismatches. The local account is the owner. A confirmed command announces one restart in the terminal and waits for readback. Filtering may briefly stop. Grant evidence expires after 15 minutes and restoration evidence after two minutes. Applications may need to retry a failed request. A readback alone cannot prove success. Slack, AI, native banners and MCP are unnecessary for terminal confirmation.

### Agent access over MCP

Configure any [MCP stdio host](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports) to run the installed executable. Use an absolute command path if the host has a different PATH.

```json
{"mcpServers":{"luluctl":{"command":"luluctl","args":["mcp"]}}}
```

The tools are `luluctl_status`, `luluctl_reviews`, `luluctl_review` and `luluctl_propose`. The last checks eligibility and returns the command to review locally. The host cannot supply a confirmation, run a shell command or install the writer through these tools. Default responses omit app names and destinations. Add `--details` to the server arguments only if you trust the host with the filtered details returned for individual incidents. The host may send its tool results to its provider. MCP runs on demand with no open network port. Monitoring continues when the host exits.


## Configure your Mac

Use the installed CLI. A fresh installation monitors locally. Enrolling a service or changing a policy cannot arm firewall writes. The examples below are independent.

```sh
luluctl config show
luluctl config set --home review --internet review
luluctl config set --timeout-ms 1500 --notice-seconds 12 --fallback apple
luluctl config set --unknown ask --diagnostics ask
luluctl config reset
```

| Option | Available values | Default |
| --- | --- | --- |
| `--home`, `--internet` | `review` always asks about otherwise eligible new grants. `verified` permits the supervised service checks. | `verified` |
| `--unknown` | `observe` lets a first unidentified peer wait for more evidence. `ask` escalates it. | `observe` |
| `--diagnostics` | `record` can suppress a verified optional diagnostic. `ask` requests review. | `record` |
| `--fallback` | `off`, `apple`, or `enrolled` for Apple followed by separately confirmed OpenAI BYOK | `enrolled` |
| `--timeout-ms` | 250–5000 ms per HTTP operation. Auto selection gives an isolated helper two seconds for startup and credentials plus two operation budgets for inventory and inference. | 1000 |
| `--notice-seconds` | 6–45 seconds for a new verified service | 6 |

Settings changes are atomic and affect new reviews. A settings change during the warning cancels the pending grant. Reset restores the table defaults, including eligible use of an already enrolled provider. It preserves model configuration, enrollment and existing LuLu rules. Use `luluctl services off` to stop new service grants. Manual decisions, evidence checks and restart limits still apply.

### Choose a decision endpoint

```sh
luluctl model configure --endpoint http://127.0.0.1:8731/v1 --model auto
luluctl model test
luluctl model monitor-test
luluctl model status
```

Choose a private IPv4 or loopback HTTP(S) endpoint ending in `/v1`. Prefer HTTPS. The optional key is sent as `x-api-key`. The server needs a models inventory, chat completions with a JSON schema and the returned model ID. Auto selects a supported Halogen model. Pin any compatible model by its exact ID to disable automatic fallback. `model request-access` can request local network access from the installed app. A foreground success alone cannot establish background access. Redact local settings and inventory before sharing output.

### Register a home service

```sh
luluctl services discover --server Local
luluctl services add --server Local --container sample-ui --port 18080 --role web
luluctl services list
luluctl services inventory
luluctl services remove 0123456789ab
```

Replace the server, container, published host port and removal ID with your own. Discovery reads the configured Komodo Core through an isolated CLI process. Set `KOMODO_CORE_URL` to a trusted private IPv4 or loopback origin with an explicit port, and supply `KOMODO_API_KEY` and `KOMODO_API_SECRET` using `luluctl credentials set NAME` or the process environment. Prefer a read-only account. Use `--container NAME` to limit discovery. Only healthy, running Compose services with unambiguous private TCP mappings on nonprivileged host ports qualify. Discovery does not enroll anything. Existing entries are retained. To change an entry remove it by ID and add its replacement.

Choose `--role web`, `api` or `inference`. A signed main app must pass code and Gatekeeper checks and contain the exact HTTPS origin. A verified supported browser can qualify for a web frontend. Add `--client PATH` only if you intend to trust a particular Homebrew executable or app for this binding. The CLI validates the installed file against a cached official bottle and signed catalog and records the formula and relative path. Arbitrary scripts and folders are rejected. All scripts executed by an approved interpreter can use its LuLu permission. LuLu cannot narrow it to a script, URL path or TCP alone.

Each new grant requires fresh passive block evidence, a positive service decision, and revalidation of the binding, client and container identity before writing. A changed container, unreachable inventory, stale package proof or manual denial stops automation. Removing an enrollment stops future grants for that binding. Revoke existing permissions separately in LuLu.


Run `luluctl model monitor-test` to check the actual installed background worker with one synthetic registry case. This needs an idle worker. The command exits with status 1 when the remote model failed, even if Apple returned a valid fallback. The result names the local model and preserves the remote failure. The request expires after eight seconds if unclaimed. Neither the test nor its reply creates a review, sends a DM or authorizes a rule. A 15-second rate limit applies. In contrast, `model test` runs in the foreground and checks only Halogen.

On an unreachable host during that background test, the isolated helper asks Network.framework for the current route to the same configured LAN endpoint. The diagnostic does not send a key or application data. `host_unreachable_local_network_denied` means macOS refused local network access for this process. See [Apple TN3179](https://developer.apple.com/documentation/technotes/tn3179-understanding-local-network-privacy) for local network privacy and app identity. The checkout login job declares its associated bundle and the app explains local network use. Neither sets permission. A successful foreground test is insufficient to establish background connectivity.

The app classifies a block before asking the owner. With a decision model configured, the local coordinator chooses the next step before delivery. The Apple model has a separate veto on independently eligible automatic restoration. With Apple review enabled and Halogen set to auto, a failed Halogen decision triggers a single on-device notification review (three-second limit). This fallback is marked `apple-local` and cannot qualify a restoration or replace a second independent review. Unresolved cases reach the owner after the enabled fallbacks finish. `model test` tests Halogen directly so an outage stays visible. Only the separately enabled service policy can qualify a new permission without a click. A lock after a failed write remains in effect until manual inspection. A reviewed failure stays reserved for the same identity, address and port.

- Only fixed categories leave the Mac for classification, covering service purpose, app type, signature status and repetition. Model test uses synthetic cases without Slack. Model status lists recent local classifications. The monitor retains the categorical decision with the incident. Model failure sends unresolved events to review. The monitor never waits indefinitely for a model.
- `model status` includes the last twelve calls with incident prefix, input class, attempts, latency and fixed stage/error codes. The monitor removes these diagnostics with the related incident. Model tests print their own timings and do not write incidents. Prior releases kept only the final result, so historical failures have no stage data.
- For a single public IP block on 443 with no attached rule, the app checks for one permanent passive deny created within one second for the exact executable and port. Recognized npm or Python registry names give a tentative package hint. Only the category goes to Halogen. The hint cannot create an offer, restore a permission or silence an incident. A Node.js label does not identify the calling script. Use `luluctl check node` to review retained events.
- Corroborated manual rules and remembered choices stay quiet without a model call. A rotating IP with the same permanent DNS rule retains the decision. An unanswered unverified question for the identical scope is not reissued while open. A verified executable with only a narrowly recognized passive diagnostic endpoint can be recorded locally when the model selects record. A name hint or mixed service evidence cannot do this. A single inconclusive IP or unknown service can wait for another attempt for up to ten seconds after classification. A repeat ends observation early.
- With a configured decision model and the default `--unknown observe`, a shared interpreter with an ad hoc signature can generate a burst of unrelated web retries. If LuLu automatically blocks three distinct domain names on port 443 within two seconds of an incident from that executable, eligible unidentified web traffic stays in `review list` as `web_batch`. A numeric peer alone never counts as a site. Exact retries stay grouped for up to 20 seconds from the first block. A short wait of up to four seconds plus scan cadence covers split scans. A batch does not identify a script or prove a connection is safe. The blocks remain in effect. Use `luluctl check Python --hours 1` for local diagnosis or `luluctl config set --unknown ask` to opt out. Functional signals, package hints, enrolled service matches, prior directory evidence and classification failures remain on their normal paths.
- `check` reads retained LuLu block records for 1–24 hours and current permanent rules. It compares normalized exact app or executable names, displays public service labels, separates current rules from earlier blocks and does not require a running monitor. A missing entry cannot prove network success. Signature verification checks current code identity only. A query does not change rules, contact the target, send a DM or run a model. A missing, inaccessible or oversized snapshot returns a diagnostic.

### Optional OpenAI BYOK fallback

With automatic model selection with Apple enabled, the app tries Halogen once. A timeout or transport failure can go to the Mac. If that attempt is also unavailable, a separately enabled third provider may classify fixed facts. A valid decision to review ends the chain. The service policy stops on authentication, schema or model identity errors. OpenRouter receives only fixed categories for application class, signature status, service type, task purpose, operation and repetition. It receives no names, network addresses, ports, paths or log excerpts. This fallback cannot authorize a restoration or override a manual decision.

**Before enrollment**, check the [OpenAI provider settings](https://openrouter.ai/settings/integrations/openai) for the workspace used by the configured `OPENROUTER_API_KEY`. Require a prioritized provider key and forbid shared capacity for all applicable models. [OpenRouter's workspace setting](https://openrouter.ai/docs/guides/overview/auth/byok) enforces this billing policy before the request. A response check alone cannot prevent a charge if the workspace setting changes. Turn this option off before changing the workspace or provider settings.

The [Decisions API](https://openrouter.ai/docs/guides/features/decisions) can be used **inside the last fallback only**. Keep the existing primary and local checks. After checking the workspace's no-shared-capacity setting, opt in with the following commands.

```sh
luluctl model confirm-openai-byok --model openai/gpt-6-luna-decisions-20261006
luluctl config show
```

This sends a synthetic billable test. The decision route calls `/api/v1/decisions` with a closed set of choices and checks the probability distribution, selected model, OpenAI provider and BYOK receipt. If the selected option has probability at least 0.85 it is final. A valid but less confident result triggers one additional billable low-reasoning `openai/gpt-5.4-nano` classification under the same provider restrictions. This threshold is a local policy choice. Errors and invalid receipts never count as uncertainty. Neither call can choose an endpoint or change a rule. A completed review from Halogen or the on-device service classifier stops before this fallback.

Run `luluctl model confirm-openai-byok` (optionally with `--model openai/gpt-…`) to make one billable synthetic request using `openai/gpt-5.4-nano` by default. The app pins the OpenRouter credential fingerprint only after a successful OpenAI response with `usage.is_byok` true. Only OpenAI is selected, provider fallback is disabled and data collection is denied. The helper rejects a changed credential. Missing BYOK evidence or a mismatched model or provider disables the enrollment. Use `luluctl model status` to inspect and `luluctl model disable-byok` to withdraw consent. The ordinary monitor probe does not call OpenRouter.

## Verified services for a new app · 0.16.1

`luluctl services enable` opts in to new persistent grants. It requires the installed supervisor, armed recovery and a configured decision endpoint. Check `luluctl services status` for the enable time, restart availability, recent incident prefixes, service classes and outcomes. Use `luluctl review show ID --names` locally for context. `luluctl services off` stops new grants and cancels pending work before application. Previously granted permissions remain in LuLu.

The first blocked request can fail. For Internet services, on a fresh block after opt-in the monitor looks for an exact, active passive deny and a named destination in the same signed LuLu extension's records. A numeric first peer needs a matching, named retry. A hostname inferred from timing cannot qualify. The code signature must match the LuLu signing key. Manual blocks, remembered decisions for the same scope, conflicting grants, changed or relocated reviewed binaries, suspected diagnostics and known shared hosts do not qualify.

- A newly installed main application in Applications must pass strict code verification and Gatekeeper. The local check reads purpose-specific signed HTTPS settings such as a [Sparkle update feed](https://sparkle-project.org/documentation/customization/), API or sign-in URL. A signed web credentials association can identify sign-in. An embedded exact origin can also qualify when a functional subdomain and bundle identifier correspond.
- For a registry, require the development-tool category or an exact embedded HTTPS origin. Standalone binaries in supported tool locations also need a Developer ID signature and an embedded registry origin. Registry examples include [npm](https://docs.npmjs.com/cli/v11/using-npm/registry/), [PyPI](https://docs.pypi.org/api/index-api/), [NuGet](https://learn.microsoft.com/en-us/nuget/api/overview) and the [Go proxy](https://go.dev/ref/mod). See [the policy](src/service_policy.py) for exact hosts and exclusions. No app-specific registration is required.
- Halogen receives fixed category, signature, service and repetition indicators. Only an `expected` vote can proceed. With Apple enabled and Halogen on auto, a transport failure or busy server triggers one structured, on-device service classification. Only a functional match qualifies (`apple-service`). The worker never substitutes an Apple decision for a remote review vote, authentication error or malformed reply. Pinned models do not fall back. The coordinator still checks the full original rule, signing identity and purpose. An ambiguous match, failure of all eligible models or missing proof leaves the connection for ordinary review. A duplicate numeric and named observation with the same verified rule, signature, executable fingerprint and service proof can share one open decision. The model cannot provide command arguments, app names or endpoints. A successful automatic grant sends no approval DM.
- The Mac must accept a restart warning. For a verified new service, cancel with `luluctl services off` during the configured warning (six seconds by default). The coordinator collects up to eight independently qualified services, rechecks live evidence and previews every append on a private archive copy. One batch uses at most one LuLu restart. Filtering can briefly stop. During a short restart interval the coordinator holds eligible services for a fresh check. An expired approval cannot authorize a restart. Uncertain writes or filter startup lock further writes for inspection. Check `luluctl repair status`. Readback confirms rule and filter state only. Retry the interrupted operation if the app did not retry.

For Internet services the exact grant covers the signed identity, including matching copies and future uses of that executable, for that host on port 443. The writer does not restrict protocol, HTTP method, URL path or calling script. Publisher declarations and service categories cannot establish the safety of all traffic or packages. To undo a grant, turn the feature off and remove the matching appended allow in LuLu. A private pre-batch snapshot is retained under the app state directory as `services-before-<digest>.plist`. Compare later changes before restoring any archive. Disable the feature before restoring a previous supervised bundle. Keep the state database and existing launch configuration.

New incidents wake the review worker immediately, and a verified decision wakes the coordinator. A numeric peer with independently confirmed service evidence skips the extra heuristic lookup. The final check reads a bounded log window covering the oldest pending incident plus five seconds. Existing permit restoration and Homebrew migration keep their 20-second warning.

For committed batches, `luluctl services status` shows durations in milliseconds. `review_ms` runs from the first observed block to queueing, `notice_ms` covers queueing to the warning, `preflight_ms` covers final checks after the warning expires, and `commit_ms` includes the write and readback attempt. `total_ms` includes the elapsed warning time. Late arrivals can share a partially elapsed warning. Check the outcome separately. Earlier records have null durations.

### Restart protection

A successful change no longer prevents unrelated changes for six hours. Each completed LuLu restart starts a **10-second minimum interval**. The coordinator permits **at most three restarts in a rolling minute** across owner approvals, automatic repairs, verified service grants and Homebrew migrations. A batch consumes one slot regardless of rule count. Cancelled notices consume no slots. The existing warning period still applies.

Use `luluctl services status` to check `restart_available`. Both that command and `luluctl repair status` show `restart_wait_seconds`, `restarts_in_window` and `restart_guard` (`ready`, `spacing`, `burst` or `locked`). Wait times describe the timer only. An active operation or uncertain result can still prevent changes. The monitor's own crash protection is separate.

A verified service queued during spacing waits only while its evidence can remain fresh. The coordinator revalidates the PID, rule and policy after waiting. A changed filter, stale evidence, disconnected caller or new manual block can cancel the operation. Explicit clicks are never replayed. The same attempted connection remains protected even after the timer expires. If a confirmed rule is blocked again, only that connection stops. If a write was interrupted or the filter cannot be confirmed, inspect LuLu before resuming any changes. Existing records and unexpired timers survive the upgrade. Never clear the database to skip a lock.

The standalone writer enforces the bounds independently under its file lock. On upgrade, run `luluctl permissions install` to replace an older writer, then check `luluctl setup`. The writer honors the last 60-second lock from the previous version. The CLI rejects mismatched writer code.

Fixtures cover an unrelated grant during the gap, revalidation of a changed rule, one restart for two services, a fourth restart refused across database reopen, an expired neighbor and a failed filter check. Process changes and network responses were simulated.

### Automatic agent attribution for new projects

Enable once per account after installing the bundle. No project enrollment or project file is required. Automatic discovery, shell integration and instruction context default to off.

```sh
luluctl tasks auto on
luluctl tasks shell on
# Restart the luluctl monitor once if already running. For a managed checkout:
make stop && make start
# Start a new agent shell.
luluctl tasks status
luluctl review show INCIDENT
```

- **Attribution.** Live LuLu PID hints must pair with the ordinary block on the same boot, extension and thread within 250 ms. The event reader only observes. The coordinator checks the process start, owner, executable, work directory and signed Codex or Claude ancestor. Missing, stale or ambiguous evidence cannot qualify. A local review shows the agent, a sanitized directory label and an observed operation. This describes a network operation, not the user's private prompt.
- **Short jobs.** `tasks shell on` adds a marked block to the account’s `~/.zshenv`. A new zsh whose immediate parent matches a supported Developer ID and executable identifier prepends the bundled Python startup zip to its inherited `PYTHONPATH`. It chains the existing sitecustomize module. Other independently launched shells do not opt in. Descendants of opted-in shells can inherit the adapter. Isolated interpreters, other shells, different network stacks or programs that clear the environment may miss this path.
- **Public reads.** The adapter handles a direct verified-TLS GET via standard Python HTTPSConnection (including urllib), port 443, with restricted headers and path, no query or body. It sends a hostname digest, a digest of the requested host and path, the calling line number and status bytes over an owner-only socket. Existing shells with the older adapter need a fresh start to provide call-site evidence. The monitor verifies the kernel peer PID, signed ancestry, matching LuLu flow, Homebrew bottle and exact deny. For an initial numeric passive verdict, one matching new automatic rule within one second and the same requesting process and hostname digest are required. No inference from IP alone. The adapter can reconnect once before any HTTP bytes are sent, only after filter and rule readback. It never replays an HTTP response or retries a TLS verification failure. Without confirmation the original failure propagates. Waiting for a decision can extend a connect timeout.
- **Other live Python jobs.** Without a socket, a still-running agent child can qualify only for a single unambiguous direct literal read with a matching named deny and observable result use, or a supported package lookup at the official registry. The caller handles retries. A Python script launched from outside the signed agent chain cannot qualify this way.
- **Scope.** A configured writer, armed service policy, fresh independent evidence, a positive model decision and a free restart guard are required. Manual denies win. Concurrent ambiguous requests stop. Restart notices, spacing and existing service restrictions still apply. A grant covers **every script using that Python installation at the exact hostname and port**, including future requests to other paths. The agent and its scripts are trusted to report request metadata honestly. Signed ancestry cannot establish the safety of arbitrary project code or the content of encrypted traffic. Keep automatic services off for untrusted work.
- **Turn off.** Run `luluctl tasks instructions off`, `luluctl tasks shell off` then `luluctl tasks auto off` before uninstalling. Start fresh shells to discard inherited environment and restart the monitor to drop PID hints. Previously applied firewall rules remain available for separate review. `luluctl services off` stops all service grants.

**Optional Codex instruction context.** After enabling the signed shell adapter, run `luluctl tasks instructions on` and start a new Codex shell. Inspect `luluctl tasks status` for the `instructions` flag. The evidence field for a matched read ends with the local purpose, such as `_research`, `_retrieve`, `_validate` or `_test`. Use `luluctl tasks instructions off` to stop reading session context.

For directly invoked Codex Python scripts, the adapter adds a digest of the thread identifier. The monitor requires a single matching owner-controlled session file held open by the signed agent ancestor. It checks the session header and reads lifecycle events and user items from the last 4 MiB for the active turn, with a 30-minute freshness limit. Original instructions and follow-up constraints are checked locally. Only the relevant text is sent by standard input to the on-device Foundation Models classifier. The decision provider gets a fixed category alongside the observed data dependency. The monitor keeps only a transient fingerprint for revalidation. A changed turn, missing context, ambiguous purpose or missing local classifier cannot authorize these script reads. A separate project enrollment, package-manager policy, or another agent's existing workflow has no access to this Codex context.

This relies on the local Codex session format and the inherited thread identifier. It cannot protect against a malicious same-account process or fabricated client metadata. Only use this with trusted jobs. The task analysis supplements the ordinary code, process, rule and destination checks. It never authorizes access by itself.

**Matching a live request.** When the live stream explicitly emits an empty boot UUID, the reader uses the kernel's boot session UUID. The durable record must match the same boot, exact Mach tick and app. The two reported wall times may differ by at most 20 ms. Resolver hints on port 53 cannot identify a web request. Repeated blocks for one tracked socket share an incident. Grouping never authorizes a rule.

**How a new destination is assessed.** The monitor checks the signed agent chain, the exact Homebrew executable and the LuLu deny. For a directly invoked Python file in the project, it parses up to 256 KiB locally without executing the code. It traces the actual GET through the program to output or an assertion. For example, a script reading two public resources but printing a value derived only from the second supplies no result evidence for the first. With the adapter, both the caller line and the digest of the exact host and path must match. The monitor rechecks the script, requesting process and decision evidence before applying a rule. There is no documentation-specific lookup or project enrollment.

**What the model sees.** The model assesses whether that input is necessary for the observed operation. The local classifier can distinguish field extraction, content verification, aggregation and reading. The model may veto an otherwise eligible request. Remote providers receive fixed categories without the hostname, URL, script, prompt, headers or response. The on-device Apple fallback can also receive the validated hostname over standard input when it fits the local input limit. No hostname is added to the model trace. Inspect `luluctl tasks status` for the local operation, evidence, model vote, rule outcome and HTTP retry status.

**Limits.** Supported shapes include direct module-level calls, constant assignments, bounded literal loops, simple context managers and straight-line reads. Computed URLs, untraceable branches, stdin programs, nested functions and other runtimes may have no eligible evidence. A static dependency describes what the executing program does with a response. It cannot prove the user's original goal, the operator of a site or the safety of the program. With instruction context off, the reader never inspects a conversation. Do not enable automatic grants for untrusted projects.

**Slack reviews.** With decision routing enabled, up to eight pending reviews without permission offers can share one owner DM within 90 seconds. The monitor edits the message for the same job, or the same runtime for unattributed web events. Each row has independent keep and dismiss actions. Permission offers stay separate. A named passive deny and a matching public peer can make a filtered hostname visible in the review. They do not create a permission offer by themselves.

**Verification.** Run `make test` on macOS with Apple Silicon Homebrew Python. Fixtures cover a fresh project with no enrollment, an initial numeric block, mismatched PID and destination, changed ancestry, manual-rule protection and the startup zip's retry behavior. The rule writer, network responses and decision votes in these tests are simulated. Before relying on unattended recovery, inspect `tasks status` in a new agent shell and verify a naturally occurring deny, the resulting service state and the caller's HTTP result separately. A listening socket alone does not confirm a firewall change.

### Optional pinned project compatibility

For an explicitly pinned project, the older public-read adapter remains available. Avoid running both adapters on a single request. Remove the per-project adapter and its enrollment when switching to automatic discovery.

1. Copy [the Python adapter](examples/luluctl_task.py) to the project root. In the project's trusted request function use `luluctl_task.open_get(opener, request, timeout)` where you would use `opener.open(request, timeout=timeout)`. Keep the existing redirect and rate limit policy. Use a non-redirecting opener for public reads. Run the client from that project root.
2. Register a named task with the signed agent executable, Homebrew Python formula, request module and exact public URLs. Pass `--url` once per intended listing. The CLI checks the official bottle at enrollment. Task and agent labels are local. Only enroll public, static URLs without credentials, query strings or fragments.

```sh
luluctl tasks add listings --project "$PWD" --source traffic.py \
  --agent /Applications/Example.app/Contents/MacOS/Example \
  --formula python@3.13 --url https://news.example.org/charts
luluctl tasks status
luluctl review show INCIDENT
luluctl tasks remove listings
```

3. The managed monitor accepts URL digests through an owner-only Unix socket. It reads the connecting PID from macOS and compares the executable, working directory, process start times, signed ancestor, Python binary and pinned local code with enrollment. Concurrent matches are ambiguous. This proves process ancestry and local file identity, not the semantic intent of every line of Python. The adapter reports the request. A process already controlling the enrolled agent or login account is inside the trust boundary.
4. A fresh, matching automatic LuLu block, a failed request, a verified public HTTPS destination, an affirmative decision model vote and the normal service policy are all required. Existing manual decisions, review-only policy, restart locks, missing proof or an offline monitor cannot authorize a grant. Revalidation runs before committing. The monitor warns before a single batched restart. The adapter retries once after rule readback and filter confirmation. If automatic processing stops, check `luluctl tasks status` for the task, service stage and retry result. A failed restart notice (`notice_failed`) or an active restart guard (`guard`) leaves the rule alone without asking the owner to make a network decision. It never retries an HTTP refusal or POST. `http_ok` means a 2xx response at the requested URL. It does not prove that the application parsed the response.
5. LuLu grants the exact **Python installation, hostname and port 443**. All scripts using that installation can reach that host, including other paths on it. Removing a task stops future decisions and does not revoke existing rules. Review those separately in LuLu. Re-enroll after changing the pinned code or Python installation. Use `luluctl services off` to stop all service grants.

The standalone privileged writer retains its fresh-rule limit. An old passive rule still requires separate review.

## Review existing permissions

```sh
luluctl rules audit
luluctl rules audit --app "Roblox Studio" --json
```

The local audit counts active permanent permissions by folder, app, address and port. Port labels suggest a possible use. They cannot establish application intent. The report flags path-based trust, public IPs, overlaps, duplicate entries and manual exceptions. An App Store identifier can link a manual exception to an app for display. Comparisons of exact pairs require the same identity, path, address, port and protocol. Preserve a passive block followed by a user permission until the applied verdict is known. Counts do not simulate rule precedence. JSON uses group digests and omits paths and destinations. The audit and `check` never modify rules or the frozen permission list.

In decision model mode, address lookups have a separate question from service connections, even during the same burst. Repeats still group within each class. A DNS grant cannot approve subsequent HTTPS traffic. A public IP can be shared or reassigned. Prefer a confirmed named service when available. Unknown traffic remains ineligible for unattended restoration even if the app has an earlier permit. For a visible, verified prior permission the owner can request restoration after Halogen and Apple review without a conversational agent vote. A failed, missing or stale review cannot qualify.

### Local directory review history

An optional owner-only `folder-evidence.json` in the local state directory holds version 1 directory, path and basename digests, executable SHA-256, a role and the basis for review. A matching executable can supply a fixed category such as backup or runtime to the existing model. Previously active services and registered jobs skip the short observation delay on an uncertain first block. New paths, possible updates and changed or unreadable files require review even if the model suggests recording. Confirmed manual denies and saved choices still take priority. No approval is created by these records. With a shared runtime the script remains unknown. The owner card and `check` explain the evidence. Neither sends paths or hashes to the model. Remove this file to resume ordinary classification. Future upgrades of path-based utilities can require a fresh permission.

## Following Homebrew upgrades

```sh
luluctl brew enroll FORMULA
luluctl brew status
luluctl brew check
luluctl brew enable
luluctl brew off
```

Before first enable, enroll each desired formula with existing path permissions, using its actual name. Enrollment requires a matching current cached bottle and records verified local evidence. This opt-in feature runs in the installed monitor with recovery armed. First enable binds active path permissions from the local folder review to their formula, version, relative executable path and rule identifiers. Re-enabling resumes that list. It does not absorb later permission changes. Status lists enrolled and excluded formulae, pending version changes, the last scan and recent attempts. Check verifies local cached bottles without modifying LuLu. A missing old download or a catalog already listing the next release is common. Only the new bottle is required when upgrading.

The worker checks the active Homebrew opt links every four seconds and waits for a stable change. It requires a newer stable Apple Silicon Homebrew/core bottle, a matching receipt and the same relative executable within the same formula. It verifies Homebrew's signed cached packages catalog against the pinned public key and checks the bottle SHA-256. The installed executable must match the authenticated bytes. For relocated executables, the verifier uses the installed Homebrew Ruby and ruby-macho library on a temporary copy to reproduce prefix changes. The comparison includes ad-hoc signing data. No candidate is run. The local Homebrew installation and the user account must be trusted. This checks the selected executable and app metadata, not every dependency or script it can load.

The worker supports the arm64_golden_gate catalog format. It downloads nothing. A foreign tap, source build, missing or outdated catalog, missing bottle, changed permissions, new manual policy or unsupported scope prevents automatic migration. Unsupported changes get up to three read-only checks per observed version per monitor run. They remain visible in status and ordinary block review still applies. There is no periodic permission sweep.

The monitor batches verified upgrades, shares the restart lock with service grants and repairs, and requires a Mac warning and acknowledgement of any configured DM before a 20-second cancellation window. Use `luluctl brew off` before writing starts to cancel. It checks the package and rules again, previews changes on a private copy and preserves only the same address and port scopes. An applicable old block is carried forward as an explicit block before the allow. Old permits are disabled. A new passive block can be retired only with a fresh matching LuLu event inside the old scope. Direct manual denies remain protected. A single restart applies the batch. The monitor waits for the new extension’s filter start record and verifies the process again before reporting success. If the rules are confirmed but that record is unavailable, history records `filter_unconfirmed` without repeating the restart. Uncertain writes latch the existing failure lock. The history records attempts and no attempted package version is automatically applied twice.

The private state directory holds the before-batch archive named `brew-before-<id>.plist`. For rollback, stop future transfers, compare the current rules against the relevant backup, verify which version is still installed, and restore only the affected permissions and exceptions. Do not restore an unrelated snapshot over newer edits. The monitor does not install or roll back Homebrew packages.

## Understanding a notification

The first lines identify the app, the executable that made the connection and its likely purpose. A helper inside an app can have a different name from the app. Standalone tools may have no identifiable parent. An executable name alone cannot establish the calling project.

- **등록된 용도** describes a known local tool. The optional private `origins.json` under the state directory maps a path digest to a short display name, a role, a SHA-256 executable fingerprint and an optional ad hoc signature annotation. The file must belong to the current user with owner-only access. A missing or changed executable loses that annotation. Display names and roles never authorize a rule.
- **예상 용도** describes a possible impact based on recognized services in the incident. The client does not inspect payloads. A domain cannot establish a particular request, model or user action. An unfamiliar service remains unidentified.
- **첫 연결** marks the attempt tied to the buttons. Later attempts can reveal the service involved without identifying that first destination. Display grouping recognizes IPv6 peers written as `address.port`. The permission checks use independent evidence.

**App names on Mac.** Some iOS apps run through a temporary wrapper with a short internal name. The owner card uses the localized name when the logged wrapper and exact rule records point to one bundle identifier and macOS finds a single matching installation with the expected executable. Display formatting preserves spaces, Korean text and title punctuation. The original paths and rule identities remain unchanged. If the match is ambiguous, the card falls back to the available short name.

**First encounter.** No registration is needed. In Apple-only mode, the first question goes out while analysis runs. For an unfamiliar app, the Mac looks for its display name, declared category, helper status and code signature. Outside opt-in agent discovery, standalone attribution checks process names and start times without reading arguments. A single matching process that predates the event can suggest a parent app. The block record has no reliable caller ID. If several copies are running or the process has exited, the caller can remain unknown.

The optional on-device model can classify filtered app and executable names, a possible parent and a verified signing identifier. A host label such as `login` or `sync` is a clue. In Apple-only mode, luluctl uses the classifications to describe what the app might do, why it might connect and what symptom to check. The open card distinguishes declared categories from guesses and shows the explanation above the counts. An inferred role cannot change the buttons, suppress a question or authorize a connection.

The owner DM can include filtered executable and app names, a registered display label, the reason a direct approval is unavailable and the limited service details below. The remote reviewer receives only predefined categories and counts. The profile, raw paths and log records stay local.

## Owner questions

With the installed supervisor and detailed owner DM enabled, send the decision card as soon as the block and available actions have been checked. Apple-only review may finish after the card arrives. The old event banner and second assessment banner are suppressed. The ordinary local JSONL consumer keeps its original semantics.

- A quiet manual block requires a LuLu verdict naming a permanent user deny and one matching active user deny in the default archive. Match the executable path, exact rule address and port. A numeric peer may have matched a named rule. Conflicting names or ports, stale or ambiguous rules and unreadable archives cannot qualify. An App Store identifier in the rule path is accepted only when the matching user allow links that key to the logged bundle in /Applications and codesign verifies the App Store signature and identifier. This additional check only affects notifications. For a relocated iOS wrapper the logged rule must name the same wrapper and executable suffix and match a unique active archive deny at its exact rule path and endpoint.
- A name such as `metrics` or `analytics` cannot establish the purpose of a connection. These hints mark the event `unverified` and stop automatic recovery. A keep vote alone cannot suppress an owner question. An older silent AI decision cannot absorb a fresh unverified block. The CLI does not inspect network payloads.
- A confirmed keep decision suppresses new questions until explicitly forgotten. The match is a digest of the executable path, rule description and peer. For consistent permanent DNS rules the named peer replaces the rotating IP. Manual, muted, unverified and other traffic for the same executable have separate incident groups. A burst closes after 15 quiet minutes. While a question is outstanding, the same executable can join that question across unverified and other categories. A keep response applies only to the first connection.
- An eligible automatic recovery uses the advance warning described below. All other unresolved incidents ask once via the configured Slack DM or locally. No delivery receipt or an interrupted send leads to the Mac fallback. A lost receipt can mean both are visible. Never retry the same DM automatically. A stalled review has a 30-second fallback. A late review cannot take over a question. The normal 120-second freshness cutoff applies.

### Optional owner DM

Use `--owner-details` only with a trusted private DM. One Slack card shows the app where available, time, count, matched rule type and up to five destinations. A small list of public service endpoints supplies labels. A service label does not establish which data was transferred. Ordinary review cards omit unfamiliar domains and IPs. An actionable new grant discloses its exact filtered host or public IPv4 address, port and signing identifier to that owner DM. Private paths, raw log messages and tokens stay off Slack. Network history is reconstructed in memory from Unified Log. If the original event cannot be verified in the 120-second window, the card falls back to category and aggregate data. The names option for local review can look back up to 15 minutes.

The installed monitor uses an OS log stream to wake the snapshot reader. Only a complete validated snapshot can advance the durable cursor. Overlap and the two-second polling fallback continue if the stream stalls or stops. The stream cannot supply approval data.

**Apple-only review.** The initial review produces a local verdict. On a new connection you can act while review is pending. When the review finishes, a single best-effort edit adds the analysis to the still-open DM. The model cannot add an action or overwrite a claimed decision. Refresh uses a short-lived in-memory button value. A restart can skip that edit and leaves the original buttons usable. A timeout still lets the owner act. Analysis and inspection leave the decision open.

**When Allow is missing.** A first block can show an IP address while the stored rule names a domain. Retry the same operation in the app. For a delivered, unanswered question, a new matching block can identify the rule. The monitor checks recent attempts observed since startup, within the original owner window. It rechecks the sender, boot, executable, peer, exact rule and eligibility before editing that same DM. A confirmed edit replaces the old buttons with new ones and records the offer. An unrelated retry, a closed question or a missed deadline cannot authorize anything. The monitor never generates network traffic for this check.

**Several approvals at once.** The first accepted click claims the restart before the warning goes out. A conflicting approval is cancelled with an explanation. Each request is tied to the original filter process and rule snapshot. After a verified restart, the spacing and burst limits survive monitor restarts. A click during that interval receives a retry time when the original offer still verifies. An invalidated offer needs a fresh review. No deferred approval runs at the end of the interval. Use `luluctl repair status` to see `restart_wait_seconds`.

| Owner action | Effect |
| --- | --- |
| No response | Current block remains. The question closes after 24 hours. |
| 기존 허용 복구 | Available only for an already approved connection with verified identity and an exact public destination visible on the card. Request a single supervised recovery before the displayed deadline. |
| 이 주소·포트 허용 / 이 IP·포트 허용 / 이 주소의 53번 허용 | Add a permanent user permission for the signed app and the single displayed host and port. This works even with zero prior permissions. The Slack click is the final approval. |
| 계속 차단 · 다시 묻지 않기 | Keep the block. Remember the first connection's fingerprint until forgotten. No new firewall rule is created. |
| 이번만 닫기 | Close this incident with no saved preference. The next incident receives a fresh review. |

**Manual approval for a new app**. Outside the opt-in verified service policy, a new grant requires a confirmed CLI preview or a valid owner button on a newly issued card. The Slack card shows the signed app identity, destination, port, effect and deadline. Old cards, synthetic tests, typed replies, model output and event consumers cannot authorize a grant. An unavailable or late model does not take the decision away from the owner.

The supervisor re-reads the incident from Unified Log and checks the signed sender, code identity, original archive digest, unique passive deny, application path and exact destination. A numeric peer can establish a DNS name only through the matching LuLu rule, including a corroborating retry on the same peer, port, process and boot. A literal public IPv4 rule can also qualify. No DNS guess, wildcard, private IP, protected deny or suspected telemetry qualifies. Only the first connection in an incident is eligible. The owner can approve a specific port from 1 through 65535 until 14 minutes 30 seconds after that block. Revalidation ends at 15 minutes. This window applies only to a previously sent card. It does not replay old events.

Slack must confirm the warning update on the same DM. The coordinator verifies the native warning submission and proceeds immediately after a direct owner click. There is no cancellation countdown on this path. It then uses the bundled writer to append one exact user allow to that signing key. LuLu 4.6.0 uses the last exact match in its item rule array. The earlier passive deny remains intact. The permission covers that signed identity, including matching app copies and subsequent connections to that endpoint, without a protocol restriction. The supervisor verifies the append, requests one reload and checks the rule order and signed filter after restart. Filtering may briefly stop. As soon as the signed filter and rule pass readback, the card tells the owner to retry. The final verdict replaces that status after observation in the same DM. A failed final update can leave the warning visible, so check `luluctl repair status`. No retries. To undo the permission, disarm, compare the corresponding backup and remove only the new user allow in LuLu.

The restore button is bound to a digest of the original rule archive, rule ID, connection identity and extension process. The supervisor independently matches the original event again. It checks the deadline, current armed policy, completed reviews, existing permission, signature, restart timing and prior attempts. Only the explicit owner decision can proceed after a model recommended keeping a block. On new restore cards the same-message advance warning and native warning still apply. Unattended restoration has a 20-second cancellation delay. Verified services use the configured warning interval. The Slack callback cannot supply a destination or invoke the writer. Stale requests cannot create an exception. Check `repair status` if an update fails.

## Automatic restoration and rollback

Automatic restoration requires an armed baseline, a configured decision endpoint and a positive second check from Apple. Both checks can veto. Only fresh automatic denies under existing permanent signed permissions qualify. The monitor requires an accepted Mac warning and, if a DM is configured, an acknowledged advance message. Run `luluctl repair off` during the 20-second warning to cancel. Native submission does not prove the banner was visible. Automatic restoration and migration share the same restart limits. Manual confirmation cannot override a failed or in-flight attempt.

The writer saves a private root-owned snapshot under `/private/var/db/luluctl/before-<digest>.plist`, atomically replaces the default archive and requests a single restart of the verified extension. It cannot coordinate with unrelated editors. Do not use another editor during application. The CLI reopens the GUI, verifies the active signed extension and rule, and watches natural verdicts for up to 20 seconds. `readback_only` means an actual allow remains unconfirmed. `allowed_observed` means LuLu recorded a matching allow. A failed or interrupted apply may have changed the archive. Inspect LuLu and `repair status` before taking further action. Never delete the incident database to defeat a lock.

To withdraw access, run `luluctl services off`, `luluctl brew off` and `luluctl repair off`, wait for any active operation to finish, then run `luluctl permissions remove` before uninstalling. Removal deletes the managed sudo rule and writer, retaining backups and previously applied firewall rules. Compare subsequent edits before removing an appended allow or re-enabling a disabled rule in LuLu. Use `make stop` to unload the matching monitor. For an upgrade from a previous development build, disarm before replacing the bundle, preserve private state and reconfigure routes and the model endpoint explicitly. Old external provider profiles and agent settings are unsupported.

## Try it first

Use macOS with Python 3.11+ and SQLite. For the desktop bundle use macOS 26+ with the corresponding Apple Command Line Tools and Swift SDK. The parser targets LuLu 4.6.0. LuLu must already be installed separately.

```sh
git clone --branch v0.16.1 https://github.com/jaeiclee/luluctl.git
cd luluctl
make test
./luluctl doctor
./luluctl events recent --seconds 900 --names
./luluctl events tail --state ./local-state --bell
```

Stop with Ctrl+C. An empty terminal is normal until a **new** block arrives. If an app is already stuck, start with `recent`. A terminal preview looks like this synthetic example.

```text
LuLu 연결 차단  Widget  14:32:05  app=1b6ea2c7b46b133dbdb91305ac18216a
```

## Homebrew · experimental source install

Choose either Homebrew or the checkout installation below. Do not run both services on the same Mac. This third-party tap builds the tagged source on your machine. It requires the macOS 26+ SDK, Swift and a Homebrew version with Python 3.15 available. There is no prebuilt Cask yet.

```sh
brew tap jaeiclee/luluctl https://github.com/jaeiclee/luluctl.git
brew install jaeiclee/luluctl/luluctl
luluctl setup
luluctl doctor
luluctl notifications enable
brew services start jaeiclee/luluctl/luluctl
luluctl events status
```

Review the [formula](Formula/luluctl.rb) when Homebrew asks about trusting a third-party formula. Stop with `brew services stop jaeiclee/luluctl/luluctl` before uninstalling. The formula builds the app under the active keg and uses `monitor --managed`. The optional Slack SDK is not included. Use the checkout installation with a persistent virtual environment for Slack.

For an existing tap, stop the old service if running before upgrading. Check `command -v luluctl` for a shadowing user-local command. Keep one installation active. The two installation methods share a private state directory.

```sh
brew services stop jaeiclee/luluctl/luluctl
brew update
brew upgrade jaeiclee/luluctl/luluctl
luluctl --version
luluctl setup
luluctl doctor
# Only if you want the background monitor
brew services start jaeiclee/luluctl/luluctl
luluctl events status
```

Before switching installation methods, disable any shell integration with `luluctl tasks shell off` in the original installation. To roll back, disarm and remove any installed writer as described above, stop the service and uninstall the formula. A previous tag can be built in a separate checkout. Preserve a backup of private state before upgrading. Older releases may not understand newer state.

## Install desktop alerts from a checkout

Run these commands from the checkout in your normal macOS login session. The install target refuses to overwrite existing files. Make sure `~/.local/bin` is on your PATH.

```sh
make install
luluctl notifications enable
luluctl notifications status
make start
luluctl events status
```

- **Install** builds one user-local CLI bundle in `~/Applications/luluctl.app` with an original icon and a command in `~/.local/bin`. Swift gives Notification Center a sender identity. The bundle embeds the same Python CLI and records the interpreter used during the build. The build is signed locally, without a distribution certificate or notarization.
- **Enable** asks macOS for permission and sends a test banner. If the native sender is unavailable, desktop monitoring can use the built-in AppleScript notification channel with a generic icon. System notification settings and Focus can silence banners. A successful request does not prove that a person saw the message.
- **Start** checks log access and loads one login LaunchAgent running `luluctl monitor --managed`. The job uses private state in `~/Library/Application Support/luluctl`. Keep the Homebrew service off on this host.
- **Stop** with `make stop`. This unloads and removes only the matching login item. To uninstall or upgrade, also move the installed command and bundle aside. Keep the private state if you want to preserve the cursor. For an upgrade, rebuild and repeat the installation steps. Rebuild if the recorded Python interpreter disappears.

### If the supervised monitor stops

Run `luluctl monitor --history` to see up to 256 transitions in chronological order, including local time and UTC offset, the operation, a fixed status or error code, any retry delay and the restart count. This command works without the incident database and never starts a worker. Check `luluctl events status` for `scan_age_s`, increasing `config.scans`, and the latest 12 entries in `monitor.history`. An older expired delivery can keep the `undelivered` warning visible even after scans resume. An expired event stays expired.

- A `read  log_timeout` with a delay schedules a retry. A failure with no retry delay can end the worker. `commit  running` means a scan succeeded. `guard  stable` means the restart allowance was restored. `guard  restart_limit` means automatic recovery stopped. A gap beyond the backfill window produces `backfill_truncated`.
- `legacy` marks records from 0.12.0, where the stage and count were unavailable. `process_interrupted` records evidence at the next launch. It cannot identify a signal or the exact time of death. The launcher records the final stop in `monitor.starts`, including when Python cannot start. Explicit start transfers that stop into the history before resetting the guard.
- The monitor atomically replaces the private `monitor.health` file on transitions. It excludes raw logs, exception messages, app names, endpoints, paths and credentials. History stays local. An invalid file produces `history_invalid`. A write failure reports `history_write_failed` and the scanner continues. History may be incomplete during storage failures.

- A transient log read failure waits 2, 5, 15 and 30 seconds between attempts. A completed ingestion restores the full retry allowance. A failed snapshot cannot advance the cursor. Previously committed pending desktop notifications can still be delivered within the freshness window.
- macOS supervises this single job with `KeepAlive.SuccessfulExit=false` and a 10-second launch throttle. The signed launcher counts starts on disk before entering Python. After the initial run and three replacement workers, a final guard invocation records the stop, requests one local alert and exits successfully without running the monitor. This also covers a missing Python interpreter. A damaged or unwritable guard stops startup.
- Ten minutes of successful scans with no gap longer than 15 seconds restore the allowance. A completed monitor restart never issues a firewall reload. Existing decision, delivery, rule reservation and deduplication records stay in place. A gap over 120 seconds is reported. Older traffic is not replayed.
- If `monitor.stopped` is true, inspect the last error and `luluctl doctor`. Resolve the cause before running `make stop` and `make start` from the supervised checkout. A deliberate checkout start resets the guard. For Homebrew, stop the service, run `luluctl monitor --reset-guard` once after fixing the cause, then start the service. This command accepts only a latched stop and leaves the service stopped. Avoid deleting the incident database.

## Optional Slack delivery

For Slack, create a persistent environment after cloning and use this install command **in place of** the default `make install`. Keep the environment for the lifetime of the bundle.

```sh
python3 -m venv "$HOME/.local/share/luluctl/venv"
PY="$HOME/.local/share/luluctl/venv/bin/python"
"$PY" -m pip install 'slack-sdk>=3.35,<4'
make install PYTHON="$PY"
```

Use your own Slack app, an existing one-to-one DM and the owner's user ID. The bot needs access to that DM, including `im:read` and `chat:write`. Enable Interactivity for buttons. For direct [Socket Mode](https://docs.slack.dev/tools/python-slack-sdk/socket-mode/) also enable Socket Mode and use an app-level token with `connections:write`. No credential is issued by luluctl.

The installed launcher supports `luluctl credentials --help`. Enter each value at the hidden prompt. Keychain items use the service `io.github.jaeiclee.luluctl`. Use `credentials remove NAME` to remove one. A shell variable with the same name takes precedence for that process. Shell exports generally do not reach a login job. Restart the monitor after credential changes. All code running in the selected interpreter must be trusted with the integration credentials loaded for that command.

```sh
luluctl credentials set LULUCTL_SLACK_OWNER
luluctl credentials set LULUCTL_SLACK_BOT_TOKEN
luluctl credentials set LULUCTL_SLACK_APP_TOKEN
luluctl review configure --slack-dm DXXXXXXXXXX --owner-details --slack-mode socket
luluctl setup
```

Each `review configure` replaces the previous review route. Select one delivery policy at a time. A summary-only route needs no app token. An unavailable direct button receiver falls back to a Mac notification. After three failed socket connections change the route or deliberately restart the monitor after resolving the issue.

| Desired behavior | Command |
| --- | --- |
| Local only | `luluctl review configure` |
| On-device review, local alerts | `luluctl review configure --apple` |
| Summary to your DM | `luluctl review configure --slack-dm DXXXXXXXXXX` |
| Direct buttons with Apple review | `luluctl review configure --apple --slack-dm DXXXXXXXXXX --owner-details --slack-mode socket` |
| Existing trusted Slack receiver | `luluctl review configure --slack-dm DXXXXXXXXXX --owner-details --slack-mode relay` |

In relay mode the receiver verifies Slack authenticity, acknowledges the event, then writes one decoded Slack `block_actions` payload to `luluctl review slack-action` on stdin. The CLI rechecks the DM, owner, original timestamp, one-time button key and current incident. It assumes a trusted local relay. Do not expose this command as an HTTP endpoint. Avoid competing Socket Mode clients on an existing bot. Run `review button-test` only when you intend to send one synthetic DM. A successful send does not verify the click path.

### Example with local automation

For a local decision endpoint, Apple veto on restoration, verified services and a private DM, first finish the install, Slack and permission steps above. Replace the sample endpoint, model and DM. Use `credentials set LULUCTL_MODEL_KEY` only if the endpoint needs a key. Start with service automation off and check the background probe before enabling it.

```sh
luluctl model configure --endpoint http://127.0.0.1:8731/v1 --model auto
luluctl config set --home verified --internet verified --unknown observe --diagnostics record --fallback apple
luluctl review configure --apple --slack-dm DXXXXXXXXXX --owner-details --slack-mode socket
luluctl setup
luluctl model test
luluctl model monitor-test
luluctl repair status
luluctl services enable
luluctl services status
```

To use the same decision policy locally, replace the review line with `luluctl review configure --apple`. Apple review requires Apple Intelligence and the on-device Foundation Models runtime. The CLI can operate without any model. No homelab webhook is configured or contacted. Other integrations can consume the [local JSONL stream](#local-integrations--jsonl-v1). This is a separate event consumer and does not turn raw blocks into approval requests.


## What the commands show

| Command | Purpose |
| --- | --- |
| `luluctl doctor` or `luluctl status` | Check app version, default archive and two minutes of log access. This cannot verify firewall enforcement. |
| `luluctl events recent --seconds 300 --names` | Group the last 1–900 seconds of history. No delivery or cursor changes. |
| `luluctl events status` | Inspect desktop scan age, gaps, delivery counts and up to 50 recent incidents. A missing scan or a scan older than 15 seconds raises a warning. |
| `luluctl rules list --names` | Count allow, block and disabled rules per default-archive group. |
| `luluctl rules inspect ID --names` | Replace ID with an exact app or group hash. Returns the matching groups, not a prediction of the effective rule. |

LuLu can use different profiles and signing identities. Only the default archive is decoded. A path hash may not match a wildcard, a moved app or a rule stored under a different path. See [LuLu's profile and rule documentation](https://objective-see.org/products/lulu.html).

## Timing, privacy and failure modes

- The CLI waits two seconds between bounded `/usr/bin/log show` snapshots. The actual delay also includes OS logging and query time. The first scan excludes history before startup. A persisted cursor overlaps 30 seconds and recovers up to 120 seconds after sleep or restart. Older gaps are reported. Records that appear late or never reach Unified Log can be missed.
- Each OS record is keyed by boot ID, Mach timestamp and app hash. The first block opens an incident. Subsequent blocks from the same path and incident group update its count until there has been a 15-minute quiet period. Different destinations for the same executable are intentionally grouped. Continuous blocking can keep a single incident open indefinitely.
- Private SQLite state stores timestamps, counts, status and pseudonymous IDs. It commits cursor and incidents together. The app ID is the first 128 bits of a SHA-256 path digest and may be guessable. Raw messages, full paths, names and destinations are excluded from this database. Inactive incidents are pruned after 24 hours on a later scan. Remembered fingerprints survive incident pruning. Slack button records store hashes, message timestamp, expiry and outcome, with cleanup on subsequent posts.
- Terminal previews and the default desktop configuration expose filtered executable names. Notification Center may retain them or show them on a lock screen. For hash-only notifications, run the foreground `events tail --notify --state DIR` without `--names` in a fresh private folder. Never post real logs, state files or personal rules in issues.
- Incomplete snapshots, redaction, malformed rows or access failures do not advance the cursor. Desktop mode retries selected transient failures up to four times per consecutive failure sequence. A corrupt or incompatible record can stop monitoring. Check status after an OS or LuLu update. Exit codes are 0 for success, 1 for warnings, 2 for errors and 130 for interruption.

## Local integrations · JSONL v1

Use a **separate private directory** and a consumer name such as `reader-one` for a custom integration. The desktop consumer is reserved. Owner labels prevent accidental mix-ups, not impersonation by other processes under the same account. Never share the directory with untrusted users.

```sh
luluctl events tail --state ./queue --consumer reader-one
# In another terminal, poll this command for the next available incident.
luluctl events next --state ./queue --consumer reader-one
```

A successful poll emits at most one line. An empty response has no available work. Consume only `v=1`, `kind=blocked`, `source=unified-log`. Ignore previews, history and synthetic fixtures.

```json
{"v":1,"kind":"blocked","id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","app":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","at":1800000000.2,"attempt":1,"lease_until":1800000010.2,"source":"unified-log"}
```

Run `events ack --state ./queue --consumer reader-one ID ATTEMPT` only after success. On failure use `events fail` with the same arguments. A lease lasts up to 10 seconds. The same incident ID can be retried after a lost receipt, so deduplicate at the consumer. Explicit failures back off for 2 and 4 seconds. Delivery stops after 3 attempts or 120 seconds. Desktop counts use `native` or `script` for accepted Mac submissions, `dm` for confirmed questions, `quiet` for silent handling, `answered` for recorded responses and `recovery` for reserved attempts. Check `repair status` for the actual outcome. These are distinct from user acknowledgements. Inspect a custom queue with `events status --state ./queue --consumer reader-one`.

## Before relying on automation

Check a fresh event in `review list` and confirm the app, signing identifier, destination, port and remaining time against LuLu. Confirm that a manual denial cannot be offered. Compare the preview with the effective rule. Verify a single local restart warning and, if enabled, the intended Slack DM and one matching in-place update. Check `repair status`, the LuLu UI and the filter's enabled state after a supervised test. Confirm the original operation succeeds on retry and that unrelated rules remain unchanged. Stop on any failed, unconfirmed or duplicate action. Review backups and the account grant before enabling automatic service or package handling.

## Development and provenance

`make test` builds the portable zipapp and exercises synthetic records through the CLI. Tests include bursts of 240, same-name executables, restarts, overlap, stale history, denied access, corruption, redaction, atomic rollback, concurrent claims, retry limits, receipts and notification routing. Fixtures use `--fixture-stdin` and cannot post desktop alerts. No live traffic is generated. `make bundle` additionally compiles the macOS entry point and renders the icon.

Preview verification on macOS with LuLu 4.6.0 used a clean source export and temporary home. The installed launcher passed signature verification, detected the running filter in read-only checks, handled local policy and model configuration, and served four MCP tools. System Python and the build interpreter produced identical bytes on a synthetic grant. A temporary installation rehearsal validated the sudoers fragment with `visudo`, checked file modes and exercised removal using a simulated owner. Writer tests used temporary archives with process operations mocked.

Live administrator provisioning, Keychain writes, a real Slack round trip, automatic rule enforcement and restart behavior on a second Mac remain unverified. No real incident or firewall restart was generated for these checks.

This independent tool uses the [LuLu 4.6.0 log format](https://github.com/objective-see/LuLu/blob/v4.6.0/LuLu/Extension/FilterDataProvider.m#L1053-L1058) and [rule constants](https://github.com/objective-see/LuLu/blob/v4.6.0/LuLu/Shared/consts.h) for interoperability. These interfaces may change. Objective-See does not sponsor or endorse this project. LuLu, its extension and its artwork are not included.

Developed with AI assistance, including code, tests and documentation. Released under [GNU GPL version 3 only](LICENSE), without warranty. LuLu is separately licensed by its authors.
