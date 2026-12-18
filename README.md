<img src="docs/icon.png" width="86" align="right" alt="A mint signal meeting a coral stop bar">

# luluctl

An app stalls, an update fails or a command keeps retrying. **luluctl** shows which executable [LuLu](https://objective-see.org/products/lulu.html) blocked on macOS and groups repeat attempts into one incident.

**Unofficial · macOS · local by default · GPL-3.0-only**

| What you want to know | Where to look |
| --- | --- |
| Which app just lost a connection? | Get a desktop alert or watch `luluctl events tail --state ./local-state --names`. |
| Is it retrying? | Review grouped attempts with `luluctl events recent --names`. |
| Which rules mention this executable? | Inspect the default rule archive with `luluctl rules list` and `luluctl rules inspect ID --names`. |
| Can I get a second opinion? | Opt into on-device or Hermes review and receive a summary in a private Slack DM. |

The public release and Homebrew formula read LuLu logs and rules. They leave firewall decisions to you. Interactive Slack approvals and automatic rule recovery are outside this release. Basic monitoring needs no root access, credentials or third-party Python packages. Network integrations are off until configured.

## Try it first

Use macOS with Python 3.11+ and SQLite. For the desktop bundle use macOS 26+ with the corresponding Apple Command Line Tools and Swift SDK. The parser targets LuLu 4.6.0. LuLu must already be installed separately.

```sh
git clone https://github.com/jaeiclee/luluctl.git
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

### Localized app names

Version 0.3.1 preserves spaces, Korean characters and title punctuation in local names. For example, a game whose executable is `2030` can appear as **바람의 섬: 2030**. To use macOS display names for wrapped iOS apps, build the native bundle and run it directly.

```sh
make bundle
build/luluctl.app/Contents/MacOS/luluctl events recent --names
build/luluctl.app/Contents/MacOS/luluctl rules list --names
```

With `--names`, the bundle can match a wrapped app’s logged rule to the default archive and ask macOS for its localized name. This also applies to desktop alerts. The lookup requires a unique matching rule, one installed app with that identifier and the expected executable. Ambiguous matches and the portable Python CLI keep the filtered filename. Names stay out of Slack summaries, model prompts and the incident database. App identifiers still use the original path.

## Homebrew · experimental source install

Choose either Homebrew or the checkout installation below. Do not run both services on the same Mac. This repository doubles as the third-party Homebrew tap. Its [formula](Formula/luluctl.rb) downloads the [v0.3.1 source](https://github.com/jaeiclee/luluctl/tree/v0.3.1), verifies its SHA-256 checksum and builds the app on your Mac. It requires the macOS 26+ SDK, Swift and a Homebrew version with Python 3.15 available. There is no prebuilt Cask yet.

```sh
brew tap jaeiclee/luluctl https://github.com/jaeiclee/luluctl.git
brew install jaeiclee/luluctl/luluctl
luluctl doctor
luluctl notifications enable
brew services start jaeiclee/luluctl/luluctl
luluctl events status
```

To upgrade an existing Homebrew installation, run the following commands. Restart the service only if you already use it.

```sh
brew update
brew upgrade jaeiclee/luluctl/luluctl
luluctl --version
brew services restart jaeiclee/luluctl/luluctl
```

Review the [formula](Formula/luluctl.rb) when Homebrew asks about trusting a third-party formula. Stop with `brew services stop jaeiclee/luluctl/luluctl` before uninstalling. The formula definition and source checksum have been checked. A clean Homebrew installation on a second Mac still needs validation.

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
- **Start** checks log access, then loads one user LaunchAgent running `luluctl events tail --notify --names` with private state in `~/Library/Application Support/luluctl`. It starts at login and runs in the current session. No KeepAlive or restart loop. Do not run a second monitor on that folder. After a fatal error, inspect `doctor`, then use `make stop` and `make start`.
- **Stop** with `make stop`. This unloads and removes only the matching login item. To uninstall or upgrade, also move the installed command and bundle aside. Keep the private state if you want to preserve the cursor. For an upgrade, rebuild and repeat the installation steps. Rebuild if the recorded Python interpreter disappears.

## Optional AI review

A new desktop incident can start a review automatically. The initial notification does not wait for either model. A second banner summarizes the assessment. You still decide whether a rule should change.

Each invocation of `review configure` **replaces** the enabled routes. These examples are alternatives. Use the installed command with the standard desktop monitor.

```sh
luluctl review configure --apple
luluctl review configure --hermes
luluctl review configure --apple --hermes --slack-dm DXXXXXXXXXX
luluctl review list
```

- **Apple** uses the on-device Foundation Models framework. It needs Apple Intelligence enabled and a model available. No automatic cloud fallback.
- **Hermes** uses your existing Hermes model provider. This may incur charges. The adapter expects a trusted Hermes installation in `~/.hermes/hermes-agent` with `venv/bin/python`, managed bootstrap and the AIAgent Python API. It requests no tools, disables context files, memory and background review, and refuses to run with a nonempty tool list. Hermes can still include its own system prompts and apply provider settings. The adapter depends on Hermes internals and may need updates.
- **Slack** requires Hermes and a configured bot in `~/.local/bin/hermes`. Replace the example with your own Slack DM channel ID beginning with D. Check the recipient before enabling. No new token is issued. The ID is stored in a private local settings file. A DM is marked sent only after an explicit successful response with a message ID. Unconfirmed sends are not retried automatically.
- **Check** with `luluctl review test` using synthetic facts and the enabled models. Add `--send-test` to request a single test DM. Disable all new reviews with `luluctl review configure`. In-flight requests cannot be recalled.

The only incident facts passed to models are an executable category, a coarse telemetry heuristic and the numbers of enabled allow/block rules for that path in the default archive. No raw logs, executable names, paths, destinations or ports are included in those prompts. The DM adds a short incident ID, fixed decision labels and a templated explanation. Raw model text is never run or forwarded. Review history stays local. The external provider and Slack may retain requests you explicitly enable.

To investigate, match the short ID in `review list` to the app hash, then use `rules inspect ID --names` or `events recent --names`. A heuristic can miss telemetry or label it incorrectly. The models cannot know which action failed or confirm the destination. Conflicting assessments require human review. A narrow exception is a suggestion to investigate, never an approval.

Review records are queued atomically with new incidents. A separate thread in the same process checks the queue. Each failed model can be retried once within the two-minute freshness window. No old history is submitted when you enable a route. In `review list`, done is 0 for waiting, 1 for completed, and -1 for failed, expired or policy-changed jobs. Check individual channel results before acting.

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
- Each OS record is keyed by boot ID, Mach timestamp and app hash. The first block opens an incident. Subsequent blocks from the same path update its count until there has been a 15-minute quiet period. Different destinations for the same executable are intentionally grouped. Continuous blocking can keep a single incident open indefinitely.
- Private SQLite state stores timestamps, counts, status and pseudonymous IDs. It commits cursor and incidents together. The app ID is the first 128 bits of a SHA-256 path digest and may be guessable. Raw messages, full paths, names and destinations are excluded from this database. Inactive incidents are pruned after 24 hours on a later scan.
- Terminal previews and the default desktop configuration expose filtered executable names. Notification Center may retain them or show them on a lock screen. For hash-only notifications, run the foreground `events tail --notify --state DIR` without `--names` in a fresh private folder. Never post real logs, state files or personal rules in issues.
- Incomplete snapshots, redaction, malformed rows or access failures do not advance the cursor. Desktop mode retries selected transient log errors twice. A corrupt or incompatible record can stop monitoring. Check status after an OS or LuLu update. Exit codes are 0 for success, 1 for warnings, 2 for errors and 130 for interruption.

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

Run `events ack --state ./queue --consumer reader-one ID ATTEMPT` only after success. On failure use `events fail` with the same arguments. A lease lasts up to 10 seconds. The same incident ID can be retried after a lost receipt, so deduplicate at the consumer. Explicit failures back off for 2 and 4 seconds. Delivery stops after 3 attempts or 120 seconds. Desktop counts use `native` or `script` for accepted submissions. These are distinct from user acknowledgements. Inspect a custom queue with `events status --state ./queue --consumer reader-one`.

## Development and provenance

`make test` builds the portable zipapp and exercises synthetic records through the CLI. Tests include bursts of 240, same-name executables, restarts, overlap, stale history, denied access, corruption, redaction, atomic rollback, concurrent claims, retry limits, receipts and notification routing. Fixtures use `--fixture-stdin` and cannot post desktop alerts. No live traffic is generated. `make bundle` additionally compiles the macOS entry point and renders the icon.

This independent tool uses the [LuLu 4.6.0 log format](https://github.com/objective-see/LuLu/blob/v4.6.0/LuLu/Extension/FilterDataProvider.m#L1053-L1058) and [rule constants](https://github.com/objective-see/LuLu/blob/v4.6.0/LuLu/Shared/consts.h) for interoperability. These interfaces may change. Objective-See does not sponsor or endorse this project. LuLu, its extension and its artwork are not included.

Developed with AI assistance, including code, tests and documentation. Released under [GNU GPL version 3 only](LICENSE), without warranty. LuLu is separately licensed by its authors.
