# Staged Live QA Planning and Installed-Wheel Qualification (#53, #58)

QA-Sensei's opt-in `qasensei_v2.planner` package layers bounded, stateless,
locally sanitized model stages over the existing native oracle and evidence
pipeline (`oracle-preview`, `oracle-freeze`, `bind`, `run`, `report`,
`export`, `verify-export`, `gate`). Existing v1 and v2 offline commands continue
to work without credentials, network access, or ManagerSensei.

## Stage pipeline

1. `qa-sensei planner-validate-config` (`sensei.qa.planner-config/1.0`):
   optionally validates a legacy native JSON file. With `--stage <id>` it
   explains the effective route without sending a model request.
2. `qa-sensei plan-acceptance` (`sensei.qa.acceptance-plan/1.0`):
   isolated from candidate code/diffs/test results; covers every authoritative
   requirement ID; gates dependent stages on `clarification_required`.
3. `qa-sensei plan-verification` (`sensei.qa.verification-plan/1.0`):
   selects qualified profiles, discriminating negative controls, fail-closed
   inconclusive dispositions, and optional passive QA P-Stack guidance only
   (`pstack.tdd` refused).
4. `qa-sensei plan-integration` (`sensei.qa.integration-plan/1.0`):
   boundary-crossing scenarios and restart controls; single-component stories
   short-circuit to `not_applicable` with zero model calls.
5. `qa-sensei plan-formal` (`sensei.qa.formal-plan/1.0`, optional):
   opt-in model-assisted `FormalPlan/v1` draft generation from selected
   formalizable criteria, explicit bounds, and assumptions. Model self-approval
   is refused (`formal_self_review_refused`); independent `freeze_formal_plan`
   must review the claim before running `qasensei-bounded-arith-checker/1.0`.
6. `qa-sensei compile-oracle` (`sensei.qa.compile-manifest/1.0`):
   deterministically compiles `VerificationPlan/v1`, every applicable
   `IntegrationPlan/v1` scenario/step/assertion/failure-restart obligation
   (via closed allowlisted actions into required `INT-<scenario_id>` native
   checks and stage-separated `pre_merge`/`landed` obligations), and optional
   frozen `FormalPlan/v1` obligations into native `sensei.qa.inventory/1.0` and
   `sensei.qa.oracle-draft/1.0` without auto-approval. Arbitrary shell
   commands and unrepresentable scenarios are refused; mutating a boundary
   assertion or formal claim/assumption changes `design_sha256` and invalidates
   prior freeze/approval. `gate --format 2 --formal-result` enforces 6-status
   formal precedence (required `counterexample` → exit 1; required
   `unknown_timeout`/`unsupported`/`no_counterexample_within_bounds`/`not_requested`
   → exit 2; `proved_under_assumptions` never upgrades failed/incomplete
   behavioral QA).
7. `qa-sensei planner-replay`:
   offline zero-call verification of any frozen `stage-output/1.0` artifact.

## Configure model routing

Install `qa-sensei[routing-yaml]` to enable repository YAML. The base CLI
still runs without third-party runtime dependencies for environment-only,
native JSON, and offline QA. If a `.sensei.yml` is discovered without the
extra, model-routed commands report `routing_yaml_unavailable` instead of
silently ignoring the file. From a source checkout, install with
`python -m pip install '.[routing-yaml]'` (or install that extra into the
Python environment running the source CLI).

For routed planner commands, the first configured applicable value wins:

| Priority | Source |
| --- | --- |
| 1 | Explicit operator invocation `--provider`, `--model`, or equivalent library input |
| 2 | OS/process environment `SENSEI_QA_<STAGE>_PROVIDER`, `SENSEI_QA_<STAGE>_MODEL` |
| 3 | OS/process environment `SENSEI_QA_PROVIDER`, `SENSEI_QA_MODEL` |
| 4 | OS/process environment `SENSEI_PROVIDER`, `SENSEI_MODEL` |
| 5 | `.sensei.yml` at `llm.tools.qa.stages.<stage-id>` |
| 6 | `.sensei.yml` at `llm.tools.qa.default` |
| 7 | `.sensei.yml` at `llm.default` |
| 8 | Existing QA overlay/native stage and native JSON `default_route` |

The CLI finds `.sensei.yml` at the current Git checkout root (including
worktrees); outside Git it only checks the working directory. Pass
`--sensei-config <path>` to select a specific file; `--config <path>`
selects the legacy QA JSON. QA does **not** read `.reviewsensei.yml`:
it is for the Review child. `.sensei.yml` is the higher-priority shared
routing configuration, not a replacement for QA's native planner policies
or Review-specific review policies.

### Planner budgets and completion

Each operational field follows the routing precedence above independently.
Changing a model or provider leaves explicit budgets in place. For example,
the following repository configuration supplies budgets for a separately
selected route. It cannot activate a provider or an optional stage.

```yaml
schema: 1
llm:
  tools:
    qa:
      default:
        max_output_tokens: 517
        timeout_seconds: 200
        max_retries: 0
      stages:
        verification:
          max_calls: 2
          max_input_bytes: 65536
          planning_headroom_bytes: 2048
```

Use `qa-sensei planner-validate-config --stage verification --allow-missing-credentials`
or `qa-sensei workflow-explain` for a zero-call inspection. The route's
`budget` reports `requested`, `effective`, `sources`, `defaults` and the
fixed artifact size. For instance, `--max-output-tokens 517` wins over
`SENSEI_QA_VERIFICATION_MAX_OUTPUT_TOKENS`, `SENSEI_QA_MAX_OUTPUT_TOKENS`
and `SENSEI_MAX_OUTPUT_TOKENS`. Use the same spelling conversions for
the other controls and for registered `advice-*` stages. Native JSON
also accepts `max_tokens` and `max_repair_attempts`. Conflicting aliases
are rejected. An explicit JSON or YAML null for `max_output_tokens`
omits the wire setting.

| Field | Default | Meaning |
| --- | --- | --- |
| `max_output_tokens` | omitted | Optional positive wire allowance. Ollama receives `options.num_predict`, the first-party Chat adapter receives `max_completion_tokens` and other compatible endpoints receive `max_tokens`. No guessed context length or universal 32,768-token ceiling. |
| `timeout_seconds` | 60 | Positive per-request timeout in the runtime's supported range. A shorter remaining deadline takes priority. |
| `max_retries` | 1 | Zero to three fresh validation repairs shared across batches. No retries for transport errors, explicit incomplete responses, empty results or exhausted capacity. |
| `max_calls` | 1 + allowed repairs | Stage ceiling including initial requests and repairs. A second initial batch needs explicit capacity. Zero blocks dispatch. |
| `deadline_seconds` | unset | Stage deadline covering all batches and repairs. |
| `max_input_bytes` | unset | Maximum UTF-8 bytes of the canonical message array. Checked again after sanitization. This measures local message size, independent of the provider's tokenizer. |
| `planning_headroom_bytes` | 0 | Space reserved within `max_input_bytes` on initial requests for a possible repair diagnostic. |
| `max_response_bytes` | 1 MiB | Local limit on the complete HTTP response, including the protocol wrapper. |
| `max_total_calls` | unset | Aggregate call ceiling for this workflow invocation. A required stage takes priority over optional advice. Verified reuse costs zero new calls. |
| `total_timeout_seconds` | unset | Aggregate deadline for this workflow invocation. Late responses cannot complete a stage. |

Aggregate fields apply at invocation, QA or global scope. All other
fields can also be scoped to a stage. The CLI operates on whole seconds.
A saved stage reduces the number of required calls only when its profile,
inputs, subject and parent artifacts still match. For example, changing
the aggregate allowance changes the route profile. A one-call allowance
cannot cover a fresh acceptance and verification pair, so the workflow
rejects that request before dispatch.
A socket timeout can delay returning a deadline hold if a read is already
blocked. No runtime profile can guarantee a provider will accept an allowance.

When configured message space is tight, acceptance partitions whole
requirements, verification partitions whole criteria and failure analysis
partitions complete failed records. Shared context accompanies every part.
These stages preflight initial requests and reserve capacity for later parts
before using a repair. An indivisible record or insufficient allowance
produces a hold. The planner validates each part and the joined result.
A completed inventory fits 64 criteria. Verification checks and pre-merge
scenarios share 32 primary slots. Landed checks have their own 32 slots.
The optional oracle `policy.limits.design_bytes` applies to each canonical
inventory and draft before freeze. The hard reader limit still applies to
the original file.

New receipts bind the exact route profile, budgets, packet digests, ordered
batch and validated result digests, finish reasons, and the first unfinished
batch (`next_batch`, one-based). The planner continues to the next part
only after the current result validates. A partial result stays on hold.
The index identifies missing coverage for inspection and does not authorize
a paid replay. An interrupted provider response or an incomplete batch
cannot be retried by passing `--resume` or `--prior-manifest` for the same live
operation. Inspect the hold and confirm the provider outcome before deciding
whether to start a new operation. After review, start a distinct operation with a
new `--operation-id`, an absent `--out-dir`, and
`--prior-manifest <previous-run>/workflow-manifest.json`. Do not pass `--resume`
or `--stage-dir` for that replan. Completed stages whose inputs still match are
reused; changed stages and their dependents are planned under the new operation.
Older complete receipts still replay offline.

A provider-reported length stop, explicit incomplete status, refusal or
empty response cannot produce completion, even if the content parses.
A provider that omits the stop field is recorded as `unspecified`. Valid
empty findings remain distinct from no output. The canonical stage file
including its newline must fit 1 MiB. If a validated payload exceeds that
limit, the receipt records a hold with its byte count and digest. An
oversized metadata record is refused before writing.

### Defaults shipped in this checkout

The versioned [`.sensei.yml`](../.sensei.yml) selects the
[documented direct Ollama Cloud API route](https://ollama.com/library/deepseek-v4.1-flash:1214-cloud):
`cloud-ollama` with `deepseek-v4.1-flash:1214`. The `-cloud` tag in
Ollama's local CLI examples is not the model ID used by its direct Cloud API.
Acceptance, verification, applicable integration and any registered
adviser inherit this QA-only default. Formal design and failure analysis
inherit it only when explicitly requested. The file does not enable
optional features, set Review routing, or send a reasoning preference.
This is a documented cloud candidate, **not a live-qualified QA route**;
a live run requires the existing `OLLAMA_API_KEY` environment channel and
uses Ollama Cloud quota. Missing credentials never fall back to local Ollama.

The [local profile](qa-local.sensei.yml) is an explicit opt-in alternative:
`local-ollama`/`gemma4:latest`, with `qwen2.5-coder:14b` for applicable
integration. This preserves the choices from the
[retained installed local qualification](#real-installed-wheel-live-qualification-receipt-58-76-77-78).
It requires a local Ollama service and those model tags already installed;
the CLI never fetches models or starts a service. Select it with
`qa-sensei workflow-explain --sensei-config docs/qa-local.sensei.yml` or pass
the same config flag to an explicitly requested planner command.

From this checkout or the extracted source archive, install with
`python -m pip install '.[routing-yaml]'`, then run
`qa-sensei workflow-explain` to inspect the defaults without a model call.
The wheel does not install checkout defaults into other directories. To
switch all QA stages to first-party OpenAI, set `SENSEI_QA_PROVIDER` to
`openai` and `SENSEI_QA_MODEL` to your OpenAI model; the pair
overrides the checkout config. For just one stage, use the corresponding
stage-scoped pair below.

### Direct APIs and legacy endpoints

`openai` pins the first-party Chat Completions endpoint and `OPENAI_API_KEY`
and uses `max_completion_tokens` without forced sampling. `gemini` selects
Google's Gemini `generateContent` API, a `gemini-*` model ID, and `GEMINI_API_KEY`.
`openrouter` selects OpenRouter's Chat Completions API, a named `vendor/model`,
and `OPENROUTER_API_KEY`. It disables upstream fallback, does not use automatic
router aliases, and refuses a completion whose reported model differs from
the requested slug. For these native selectors the endpoint and credential
binding cannot be overridden. `openai-compatible` still accepts the existing
custom native JSON endpoint and credential association; existing configurations
using the first-party OpenAI endpoint also retain their old identity. Do not
switch providers on an old operation to force it to resume.

For example, before initiating any request:

```sh
qa-sensei planner-validate-config --stage verification --provider openai \
  --model gpt-6.2-sol --reasoning medium --allow-missing-credentials
```

This verifies configuration and admitted capability, not API authentication
or live support. Only the exact first-party capability table implies optional
reasoning options. A Gemini or OpenRouter route with an unadmitted reasoning
option is held; it is not silently dropped. Token counts and actual charges are
unknown when the response contract does not establish them. These native routes
have offline contract coverage; exact live fixtures are manually qualified
independently and do not run in CI.

### Opt-in outbound privacy for embedded QA

An embedding process can select the QA-owned
`qasensei_v2.outbound_privacy.outbound_privacy` adapter for one task. Pass an
already-entered local session exposing `sanitize(packet, native_action=...)`,
an independent `require_clean(packet, policy=..., native_action=...)` verifier
that returns `None` on success, and an authorization callback. Both privacy
callbacks must run in process. The session and QA both keep task-local
pseudonyms in memory. The host must provide an immutable policy and a 64-hex
binding digest identifying the selected contract, policy and admitted grant.

```python
from qasensei_v2.cli import dispatch_v2
from qasensei_v2.outbound_privacy import outbound_privacy

# Supplied by the embedding host for this job.
with session_factory(immutable_policy) as session:
    with outbound_privacy(
        session,
        require_clean,
        authorize=check_current_grant,
        binding_sha256=admitted_privacy_digest,
        policy=immutable_policy,
    ):
        exit_code = dispatch_v2([
            "plan-acceptance", "--story", "story.json", "--subject", "subject.json",
            "--provider", "local-ollama", "--model", "your-configured-model-id",
            "--out", "acceptance.json",
        ])
```

The authorization callback receives a surface name and the exact HTTP URL
or the logical destination `qa-shared-artifact`. Its grant must cover the
selected provider endpoint and the output destinations the host gave to QA.
QA checks the grant on each request and output boundary, including repairs.
The host may disable integration for new jobs by omitting the context.
A same-operation live workflow resume must restore its original privacy
binding. A changed or missing binding holds resume before sending.

| Path | Privacy boundary |
| --- | --- |
| Acceptance, Verification, Integration, Formal, advice personas and failure analysis | Native sanitization and optional projection on the complete inline packet, including qualified skills and repair diagnostics. Both native evaluation and the exact HTTP check must pass. |
| Ollama local/cloud, OpenAI, OpenAI-compatible, Gemini and OpenRouter HTTP adapters | Check the complete JSON body and destination after adapter assembly. Size includes adapter fields and UTF-8 expansion. The exact checked bytes are bound to each send. Native authentication is carried only in its intended header. |
| Codex, Gemini CLI and Muse | Hold before version, login or model processes launch. QA cannot verify the final provider bytes or all context visible to these executables. |
| Custom transports, opaque attachments and tool loops | Hold custom transports and uninspected attachment channels. QA's HTTP planner offers no executable tool loop. It can accept tool observations as inline structured input. |
| Provider responses, stage caches and planner replay | Screen the response envelope, structured response, completed receipt and reused cache projection independently. A privacy refusal cannot trigger a repair. |
| Shared v2 reports, linked verification and export handoffs | Screen rendered output, export JSON and its native report, manifest, receipt and marker. External dependency references need a separate authorized reader. Private evidence stays available for native verification. |

This binding is an in-process API. The standalone CLI keeps its native privacy
behavior and acquires no additional dependency. Use the standalone path for
local evidence capture, architecture execution and workspace commands. An
embedding host must choose the screened surfaces for any sharing of those
artifacts. Native verdicts, frozen oracles and export identities remain
authoritative. The opt-in export holds if any covered document fails screening.

`tests/test_sensei_core_3.py` exercises the actual HTTP adapters and v2 export
using a synthetic local session, fake HTTP opener and zero model calls. The
fixtures include zero-launch controls on the native routes. Qualification with
an installed privacy implementation and external native CLIs is separate.

### External planner CLIs

For each native CLI stage, configure the provider, model ID and
`provider_options.<provider>.version` in trusted native JSON or stage YAML.
Use the version reported by the executable qualified for that adapter's
protocol. Before sending a prompt QA checks the executable identity and
reported version. Changing the version or model changes the route identity.
An operator-supplied model ID does not establish live qualification.

The `codex` adapter takes `executable` (an absolute path, or find `codex` on PATH)
and `account_home` (an absolute, already authenticated
**dedicated** `CODEX_HOME`); `reasoning_effort` is optional and bound to the stage.
QA does not read or copy credentials; it performs a local version/login probe,
then passes only the projected request to an isolated one-turn subprocess.
A personal profile with global instructions/skills is refused, and the API key
route is never substituted. `workflow-explain` does not launch any CLI and
shows only its public adapter, requested version and binary digest.

`gemini-cli` uses the dedicated `GEMINI_CLI_API_KEY` and a temporary
single-model headless configuration. QA requires a qualified executable that
forwards the provider's terminal `modelVersion` with the answer, one
successful request for that model and zero tool calls. The stock headless
JSON format can omit that field. Missing or mismatched attribution holds the
stage and retains aggregate token usage when available. Utility-model entries
in the statistics are counted in usage without being treated as the answer's
model. Planner call counters count native CLI launches. No CLI-specific
token limit or explicit Gemini CLI reasoning setting is admitted by these profiles.

`muse` is recognized for the offline
terminal contract, but account-backed execution deliberately holds pending
proof of native personal-context exclusion. Its observed model/usage must not
be invented from the requested model. All native transport fixtures are
synthetic. Live provider qualification is separate and must not be added to CI.

### Example configuration for another checkout

```yaml
schema: 1
llm:
  default:
    provider: openai-compatible
    model: your-configured-model-id
  tools:
    qa:
      default:
        model: your-qa-model-id
      stages:
        acceptance:
          model: your-acceptance-model-id
        advice-edge-cases:
          model: your-adviser-model-id
```

| Model stage ID | Stage environment suffix | Dispatch condition |
| --- | --- | --- |
| `acceptance` | `ACCEPTANCE` | Acceptance planning |
| `verification` | `VERIFICATION` | Verification planning after acceptance |
| `integration` | `INTEGRATION` | Selected boundary obligations only |
| `formal` | `FORMAL` | Requested and an eligible criterion is selected |
| `failure-analysis` | `FAILURE_ANALYSIS` | Requested advisory analysis |
| `advice-<registered-id>` | `ADVICE_<NORMALIZED_ID>` | An installed workflow recipe registers a separate adviser call |

Stage suffixes uppercase letters and replace non-alphanumeric characters
with underscores. For example, a registered adviser `edge-cases` uses
`SENSEI_QA_ADVICE_EDGE_CASES_MODEL`. Ambiguous normalized IDs are rejected.
A prompt-only change uses its existing stage; clarification, offline replay,
native compilation, the formal checker, profiling, and verification of
installed tools do not select a model of their own.

Omitted or blank environment values are unset. A model-only override can
use a compatible configured provider/profile. When changing provider, supply
the model at the same or higher priority unless the lower model is explicitly
bound to that same provider. Changing provider never borrows an old endpoint
or credential alias. QA refuses known first-party OpenAI model IDs on
Ollama, and rejects both `:cloud` and `-cloud` tags on the local adapter.
These checks apply even when both fields come from a single source. An
unknown model name alone does not grant any optional capability.
Selecting `openai-compatible` as the provider through the shared file,
environment or invocation uses the first-party
`https://api.openai.com/v1` adapter. To select a compatible custom endpoint,
configure an explicit native profile; a model-only override retains it. The OpenAI key is
supplied through the existing `OPENAI_API_KEY` environment channel for the
first-party adapter, not through YAML or repository variables. No built-in
provider or model is silently selected.

Use normal OS environment assignment before invoking the CLI; a no-call
check is available on macOS/Linux and Windows PowerShell:

```sh
export SENSEI_PROVIDER=openai-compatible
export SENSEI_MODEL=your-configured-model-id
qa-sensei planner-validate-config --stage acceptance --allow-missing-credentials
```

```powershell
$env:SENSEI_PROVIDER = "openai-compatible"
$env:SENSEI_MODEL = "your-configured-model-id"
qa-sensei planner-validate-config --stage acceptance --allow-missing-credentials
```

GitHub Actions repository variables do not become process variables
automatically. The repository's deterministic QA CI does not wire any model
keys or run model calls. In a separate, trusted workflow that intentionally
runs the live planner, install the YAML-capable CLI, run from the trusted
checkout, and explicitly map only the wanted caller variables to that step:

```yaml
env:
  SENSEI_PROVIDER: ${{ vars.SENSEI_PROVIDER }}
  SENSEI_MODEL: ${{ vars.SENSEI_MODEL }}
  SENSEI_QA_MODEL: ${{ vars.SENSEI_QA_MODEL }}
  SENSEI_QA_ACCEPTANCE_MODEL: ${{ vars.SENSEI_QA_ACCEPTANCE_MODEL }}
  SENSEI_QA_REASONING: ${{ vars.SENSEI_QA_REASONING }}
  SENSEI_STAGE_ROUTES: ${{ vars.SENSEI_STAGE_ROUTES }}
```

`SENSEI_STAGE_ROUTES` is an optional non-secret stage-variable bridge for
operator-registered stages when individual variable names cannot be wired
ahead of time. Example: `{"qa":{"advice-edge-cases":{"model":"your-adviser-model-id"}}}`.
It has the same scope as per-stage environment values; conflicting values
at that scope are errors. Do not use this bridge for keys or endpoints.

An applicable live stage with no configured compatible provider/model pair
returns `llm_route_unconfigured` rather than calling a fallback model.
`workflow-explain` can describe an unconfigured recipe without model calls.
Live workflow checkpoints bind exact route identity, including endpoint and
profile. A retry preserves that route; a same-operation resume refuses to
change it. Use a new operation/output directory and `--prior-manifest`
for selective reuse when intentionally rerouting; use `planner-replay` for
offline verification. The first-party adapter uses the
[Chat Completions API](https://developers.openai.com/api/reference/resources/chat/subresources/completions/methods/create)
with `max_completion_tokens` when a cap is configured; it does not force a
sampling temperature. Custom compatible endpoints retain their legacy
request parameters. Dummy transport tests check request shape and usage;
they are not live provider qualification.

### Optional reasoning effort and native settings

Set `reasoning` alongside (or independently of) a provider/model in
`.sensei.yml`, a native QA route, or an explicit `--reasoning` flag.
`SENSEI_REASONING`, `SENSEI_QA_REASONING`, and
`SENSEI_QA_<STAGE>_REASONING` follow the same resolution order as the
model. A missing or blank variable inherits; omitted reasoning stays
omitted on the wire. `off`, `low`, `medium`, and `high` express
portable intent. No unsupported intent is translated to a weaker setting.
For example `off` maps to OpenAI's `none` where accepted; the GPT-6.2
models reject that choice. A standalone reasoning-only setting can carry
across a model override only when the newly selected exact adapter, endpoint and model support it.
Intent declared alongside provider/model is scoped to that resolved tuple
and discarded, with its source reported, when the tuple changes.

For native controls use `provider_options` in routing configuration or
explicit `--provider-options '<JSON object>'`, not as an environment
variable. QA currently declares these options:

| Provider | Native option | Accepted only when |
| --- | --- | --- |
| `openai-compatible` | `reasoning_effort` | The exact model and Chat Completions profile support the requested value |
| `local-ollama`, `cloud-ollama` | `think` | The exact endpoint/model exposes the requested boolean or named level |

Native options bind to the provider, model and endpoint resolved at their
own layer, even if the layer inherits those fields from a lower priority.
A change to that tuple discards the options and records the source.
QA-specific option maps require recognized QA adapter names. Other
tools retain their own option namespaces. If both applicable
portable intent and a native setting are present, their wire values must
agree. The Ollama adapter understands the `think` protocol field, but the
current shared capability manifest qualifies no Ollama model/setting tuple;
an explicit unqualified request fails instead of assuming a level.

QA packages the
[shared non-selecting capability catalog](../qasensei_v2/planner/provider-capabilities-v1.json).
Only its exact `openai.chat.text.v1` rows qualify reasoning on QA's current
OpenAI adapter. QA does not substitute Chat Completions for a Responses
profile; for example, GPT‑6.3 Astra's Responses `max` is not supported by
QA's Chat adapter. The catalog never chooses a provider or model. A native
QA profile's optional `reasoning_capabilities` can only narrow documented
values for its matching route; a declaration cannot qualify a custom origin
or add a capability. No live discovery or fallback is performed.

Unsupported capability or contradictory settings produce a typed error
before dispatch. `workflow-explain` shows admitted settings, provenance,
dropped options and the capability profile/catalog digest without dispatch.
The admitted settings and capability digest are part of the live workflow
checkpoint identity. For stages that request reasoning, completed and held
receipts include `route.reasoning` with the requested wire value, profile,
capability schema, digest and qualification status. This records what QA
requested. It cannot establish how the provider processed that setting.
Offline replay verifies the recorded artifact without loading the current
catalog. Legacy receipts and stages with no reasoning request omit this
field. Shared fixtures cover mock behavior only.

## Required formal evidence

Freeze the reviewed formal plans into the oracle before binding a candidate.
For each required plan, run `formal-check` using the subject digest from the
bound plan and the SHA-256 of the exact frozen oracle bytes. Supply that oracle
and every required result to the gate. Repeat for each new subject, including
a separate landed artifact.

```sh
qa-sensei formal-check --plan frozen-transfer.json \
  --subject-digest "$SUBJECT_DIGEST" --oracle-sha256 "$ORACLE_SHA256" \
  --out transfer-result.json
qa-sensei gate --format 2 --export export.json --oracle oracle.json \
  --formal-result transfer-result.json
```

A standalone checker can analyze a plan without a subject or oracle. Its
result alone cannot qualify an observation. The gate evaluates a report
or export against the required plans selected by the frozen oracle or a
caller-supplied expected set. For each required plan, the result and
observation must carry matching subject and oracle digests. A missing,
malformed or different value produces the corresponding
`formal_subject_mismatch` or `formal_oracle_mismatch` reason and exit 2.
These reasons identify the field and plan. Historical optional results may
omit the pins. Any pin supplied by the observation or result must be a
64-character lowercase hexadecimal digest. When both supply a pin, the
values must match. A required counterexample fails even if runtime behavior
passes. A proof about an abstract model cannot upgrade failed runtime checks
or establish correspondence to the installed implementation.

## Mandatory boundaries in each phase

Pass `--require-landed` to both `plan-integration` and `compile-oracle`
when the operator requests both phases. The saved stage envelope contains a
digest of the request. The compiler cannot infer that flag from the digest.
It always checks the declared scope and the verification plan's selected
boundaries, even when the flag is absent.

Each phase must cover all selected boundaries. Scenarios in the same phase
may split that work. Every scenario claiming persistence needs its own
write, restart and subsequent persisted read. A preliminary read may record
the prior state. It cannot satisfy a named persistence assertion, even with a
valid later read in the same scenario. A new write starts a new cycle.

The restart rule matches the case-insensitive substrings `persist`, `durab`,
`restart`, `storage` and `datastore` in a selected obligation. Include one
of these in a durability obligation. A name like `survive_new_process` alone
does not require a restart. A caller can also explicitly require a restart
for every scenario through the validator API.

Give each scenario a unique ID and each step a unique ID within its scenario.
List one distinct boundary assertion per observation in step order, including
each preliminary `assert_json`. A single selected boundary can use descriptive
assertions. With multiple boundaries each assertion must name a selected
obligation exactly. Scenarios can cover different subsets in the same phase.
The validator reports missing obligations by phase and unselected names by
scenario. Each scenario criterion must appear on a read. Step criteria outside
the scenario are refused. Native compilation separately checks whether the
selected profile can execute the proposed actions.

A landed-only plan is legal when its declared scope is `landed`. With
`--require-landed` an omitted pre-merge or landed phase is reported as
`missing_landed_scenario`. The architecture fixture records the approved
mapping digest in frozen setup metadata. Its cold CLI probe makes one JSON
observation per phase. The mapping identifier is never a runtime command.

## Native integration observations

For an applicable boundary, the catalog entry must be explicitly qualified.
The compiler binds each read step and its assertion in `setup.assertions_by_step`.
The installed runner stores the expected and actual JSON by step ID under
`observations` in the check receipt. Both sets must match exactly. Later output
cannot erase a failed read. The compiler rejects an override that would replace
an action, an expectation, mandatory cleanup or the comparison method.

For a CLI persistence check, use `write_note`, `restart_service` and
`assert_persisted`. The write step's `expected_effect` is the text to store.
Each operation runs in a fresh process against the same isolated data directory.
To check an append, put `seed_data` before the write. An explicit
`assert_unrelated_preserved` reads that earlier row by its own ID. With
`preserves_unrelated_data` enabled the compiler supplies a separate seed or read
when omitted. The generated read binds the step ID `preserve_unrelated` to
`preserves_unrelated_data` in the same frozen map. A declared step cannot
reuse this ID when the extra read is needed. Named reads must follow the
append in the same check. An additional write, an unbound seed or an unnamed
read in that group is refused before dispatch. Reusing a row ID fails.
A registered architecture JSON probe uses a fixed argument vector and the
operator's exact expected object.

A live service or browser journey currently reports one persisted value per
check. The compiler holds unsupported extra assertions, including a request for
a separate unrelated-row read on those profiles. Run the real Linux opt-in
matrices before claiming host qualification. Fixture-double results are
synthetic.

Run `python -m unittest discover -s tests -p test_integration_observations.py`
to exercise six good and faulty wheel bindings with two reads in one check,
then six more with independent mandatory checks. The two exit-zero faults
alter the latest or immediately preceding read by numeric row ID. The
single-write landed control starts in an empty store. Both the pre-merge and
landed gates must fail on the matching observation while the other passes.
Each case builds from its own local Git commit. The export and gate check
the exact source, wheel, plan and oracle against a local operator receipt.
These isolated builds carry no CodeSensei attestation or hosted merge.

## Independent accounting control

Use a fresh standalone QA wheel environment and an externally pinned Z3 4.13.4
executable. Run the script from the extracted source distribution root (where
`tests/` and `fixtures/ledger-cli-v2/` are co-located; `MANIFEST.in` includes
both). The output directory must be new so an earlier result cannot be reused.
The checker stays outside the QA runtime and no model or Manager process is
needed.

```sh
python -I /path/to/source/tests/qualify_formal_accounting.py \
  --z3 "$Z3_EXECUTABLE" --z3-sha256 "$TRUSTED_Z3_EXECUTABLE_SHA256" \
  --out "$NEW_OUTPUT_DIRECTORY"
```

The fixture pins the ledger conservation requirement and two translations
before building either wheel. It checks a nonzero legal transfer, then asks Z3
for a violation over integer balances. Read the saved SMT-LIB input and solver
output alongside each frozen plan, native result, receipt, export and gate.
For a transfer of 4 from 10 to 5, debit and credit must produce 6 and 9.
The missing-credit implementation returns 6 and 5 with exit zero.
Each runtime check binds a clean local Git candidate. Its commit, tree and
diff must match the build, and its subject and oracle must match the proof.
The two faults must produce separate gate reasons even when both occur.

| Accounting model | Installed wheel | Expected gate |
| --- | --- | --- |
| Conserves the total | Good | 0 |
| Conserves the total | Missing credit | 1 for the runtime check |
| Missing credit | Good | 1 for the checker counterexample |
| Missing credit | Missing credit | 1 for both failures |

With both the passing model and good runtime fixed, omit or swap one proof
identity at a time. Each of those four cases must return 2 with only the
corresponding mismatch. The test-only approval and local build fixtures do
not establish independent human approval, CodeSensei attestation, or
correspondence between an abstract model and an implementation.

## Real installed-wheel live qualification receipt (`#58`, `#76`, `#77`, `#78`)

Executed on December 25, 2026 in a fresh isolated virtual environment outside
the checkout with `manager-sensei` verified absent (`standalone_manager_absent: true`).

- **Wheel SHA-256:** `01a61509711f75873e6cb3bb40e54dda2a5dab461cb885a0ac940e74d16427df`
- **Story:** `ledger-cli-v2` (installable pure-stdlib cross-process durable CLI fixture under `fixtures/ledger-cli-v2/`)
- **Profile executed:** real `installed-package/1` (`bind -> run -> report -> export -> verify-export -> gate`; no direct Python shortcuts and no `fixture-double/1`)
- **Command:** `tests/qualify_live_pipeline.py --config live-config.json --fixtures-root fixtures --out live-receipt.json`
- **Acceptance Analyst (global default route):**
  - Provider/model: `local-ollama` / requested `gemma4:latest`, observed `gemma4:latest` (`mode: "live"`)
  - Calls / repair attempts: `1` / `0`
  - Usage: `544` input / `1691` output / `2235` total tokens (`cost_usd: null`, local inference)
  - Sanitization: `builtin-local/1` v`1.0.0` (`clean`, 0 replacements)
  - `input_digest`: `fc40dffaa1d54cb2e8fb70ccabc3f70c335ab687219585af71b69b334c9ba8b6`
  - `output_digest`: `dfa552a0d296785bc09e8e7579b3d140421de452f1f6db79cb6bc719597ef43`
  - `artifact_digest`: `d929bb71ed030749d5cb799ad9ade3eb5c7defefee784e3024c8648b9d2cd289`
  - Offline replay dispatched calls: `0`
- **Verification Designer (global default route):**
  - Provider/model: `local-ollama` / requested `gemma4:latest`, observed `gemma4:latest` (`mode: "live"`)
  - Calls / repair attempts: `1` / `0`
  - Usage: `1039` input / `1981` output / `3020` total tokens (`cost_usd: null`, local inference)
  - `boundary_obligations`: `["persist_across_subprocess_restart"]`
  - Sanitization: `builtin-local/1` v`1.0.0` (`clean`, 0 replacements)
  - `input_digest`: `595837e89ab12694b33c0e5c86d45ab1f9d095742cebbea2e057ae60c5ffee25`
  - `output_digest`: `41b867721fafcb6c07821df4f31949c1667064bae6dace33968857c1c6420c0b`
  - `artifact_digest`: `11023deb3100d89d7a0ad9f1a613922ed82a9a83c70ef7fae46468c3f1199c05`
  - Offline replay dispatched calls: `0`
- **Integration Designer (explicit per-stage override route, `require_landed_scenario=True`):**
  - Provider/model: `local-ollama` / requested `qwen2.5-coder:14b`, observed `qwen2.5-coder:14b` (`mode: "live"`)
  - Applicability: `applicable` (`scenario_count: 2`, compiled checks `["INT-scenario1", "INT-scenario2"]`, `pre_merge` + `landed`)
  - Calls / repair attempts: `1` / `0`
  - Usage: `742` input / `921` output / `1663` total tokens (`cost_usd: null`, local inference)
  - Sanitization: `builtin-local/1` v`1.0.0` (`clean`, 0 replacements)
  - `input_digest`: `2ee77fac22c34cae75ac323371718af974c4f2b6b179bac14c2b663a62829f86`
  - `output_digest`: `695dcffc7d6c8b1ce3196340e7040f72f637596808d90ef1067cc924837dae13`
  - `artifact_digest`: `baf0b5f1a952b80195b38db9a6873dabe2b9dd0419dc52c5bb0f987cb35a98ec`
  - Offline replay dispatched calls: `0`
- **Optional Formal Designer (global default route) + independent pinned checker:**
  - Provider/model: `local-ollama` / requested `gemma4:latest`, observed `gemma4:latest` (`mode: "live"`)
  - Calls / repair attempts: `1` / `0`
  - Usage: `578` input / `1016` output / `1594` total tokens (`cost_usd: null`, local inference)
  - `input_digest`: `5354b66d852cab48207d0ac4153e9747a64c71056542173985bae03ba422c8a5`
  - `output_digest`: `c5760db57e18cac179de396f49c5e6127ad36e46f9fc7d5b3373e99e565b4e59`
  - `artifact_digest`: `bf8dd886e0c66c754fba3dc9710ebbc49146dbef4d2e0ac2d026f42e5bba9bbf`
  - Checker: `qasensei-bounded-arith-checker/1.0` v`1.0.0`, `plan_id: "FP-ledger-cli-conservation"`, `plan_digest`: `576ecd8edee01b71fb1334a34f7f92337df211606d310eb42db109aabd472076`, `status: "proved_under_assumptions"`, `states_checked: 405`, `correspondence_verified: false`, `implementation_proof_claimed: false`, `replaces_behavioral_qa: false`
  - Negative gate controls: `proved_does_not_upgrade_failed_qa: true`, `counterexample_fails_good_qa: true`, `bounded_only_required_holds_good_qa: true`
  - Offline replay dispatched calls: `0`
- **Advisory Failure Analyst (global default route):**
  - Provider/model: `local-ollama` / requested `gemma4:latest`, observed `gemma4:latest` (`mode: "live"`)
  - Calls / repair attempts: `1` / `0`
  - Usage: `689` input / `1370` output / `2059` total tokens (`cost_usd: null`, local inference)
  - `input_digest`: `c0f6a2d7683a919c3b857d0bb8fb979875821edfcb06307554f207b1e0cdb9e5`
  - `output_digest`: `0f78c69fa17aec4f140049811a3e227852ca6ef37e83d7c33828cf6f548448b4`
  - `artifact_digest`: `dcd63981182b9d0068dbc567dc816871499c4804e406b0470382065e2922cac9`
  - `advisory_only: true`, `verdict_mutated: false`, `failure_analyst_export_unchanged: true`
  - Offline replay dispatched calls: `0`
- **Live synthetic-secret sanitization & exact wire-capture probe (`#63`, global default route):**
  - Provider/model: `local-ollama` / requested `gemma4:latest`, observed `gemma4:latest` (`mode: "live"`)
  - Calls / repair attempts: `1` / `0`
  - Usage: `598` input / `1602` output / `2200` total tokens (`cost_usd: null`, local inference)
  - Sanitization: `builtin-local/1` v`1.0.0`, `policy_id: "qa-local-sanitize/1.0"`, `status: "applied"`, `replacements_count: 3`, `fields_replaced_count: 1`
  - Wire capture: `wire_contexts_captured: ["initial"]`, `raw_secrets_absent_on_wire: true`, `raw_secrets_absent_in_receipt: true`, `repeated_token_consistent: true`
  - `artifact_digest`: `5195df21ceb58471014c67c43e108fea38a894dd2804a1c495796b35c69521b4`, replay `0` calls
- **Risk selection (`#60`):**
  - `selected_mandatory_check_ids`: `["CHK-C1-Persistence-Add", "CHK-C2-Persistence-Append", "CHK-C3-Conservation-Transfer"]`
  - `ignored_mandatory_waive_attempts`: `["CHK-C1-Persistence-Add"]`
  - `selected_optional_check_ids`: `["OPT-high-risk"]`
  - `deprioritized_optional`: `OPT-low-risk` (`deferred_by_budget:unrelated formatting`, `risk_score: 15`, `estimated_cost_seconds: 30`)
- **Compiled & frozen native oracle (frozen before candidate exposure):**
  - `valid_for_freeze`: `true`
  - `compiled_integration_check_ids`: `["INT-scenario1", "INT-scenario2"]`
  - `design_sha256`: `baeadb0c127108d04fd722f4baec95777fd51f8cb9c03517ac8dadc0cabc489e`
  - `oracle_sha256`: `8176e8b74f989406178816aee193a5d5dad32fba44713d7f10ce3096f5996f05`
  - `integration_assertion_mutation_invalidates_design`: `true`
- **Real `installed-package/1` behavioral runs (`pre_merge` + `landed`) & negative controls:**
  - `pre_merge` faulty zero-exit wheel (`cfd4e81b80e2988552582789165b07dd89d1a7c0a51256be7a13eb9c8462ef99`): `verdict: "failed"`, `gate_exit: 1`
  - `pre_merge` good wheel (`e428d83109fa8d23f8b98c0d69dfe4ba6d81fa819f7e8d0c9df475ac6a393`): `verdict: "passed"`, `gate_exit: 0`, `good_export_sha256`: `a4c275caf1eb9807fff5edd19e5f987df4cec1ff078f7f36612fd3cfd155a063`
  - `landed` obligation (`landed_obligation_present: true`): good wheel `verdict: "passed"`, `gate_exit: 0`, `landed_verify_export_ok: true`; faulty zero-exit wheel `verdict: "failed"`, `gate_exit: 1`
  - Relocated negative controls: `relocated_wrong_sha_refused: true`, `tampered_evidence_refused: true`, `changed_subject_refused: true`, `skipped_mandatory_held: true`
  - Note on `stale_oracle_refused`: the live runner originally passed `"expected_oracle_sha256"` instead of `"oracle_sha256"` (`false` in that JSON); fixed to `"oracle_sha256"` with an assertion in `tests/qualify_live_pipeline.py` and verified (`pin_mismatch`) in `tests/test_target_arch_e2e.py`.

## Limitations

- `cost_usd` is `null` (unknown) for local Ollama inference; remote cloud TLS
  calls (`cloud-ollama`) on macOS python.org Python require caller-configured
  `SSL_CERT_FILE` / CA bundle.
- `container-service/1` and `browser-journey/1` remain qualified on
  `linux/amd64` only (see `docs/container-service-profile.md` and
  `docs/browser-journey-profile.md`).
- Authorized Daybreak evaluation remains open under `#63` (no Daybreak
  binary/service is present on the qualification host).

## Round-2 installed CLI & Manager `#120` qualification receipt (P0-1, P0-2, P1-1)

Executed on December 25, 2026 via the ordinary installed `qa-sensei` CLI
executable in a fresh isolated virtual environment outside the checkout
(`standalone_manager_absent_during_qa: true`).

- **Wheel SHA-256:** `e8f113b1a5902164fc97628c1f5ae373d63215cd09c1fb1451b15b2e441266fc`
- **Before-fix P0 reproductions on `60b5f0c`:**
  - P0-1: `VerificationPlan` with `boundary_obligations: ["persist_across_subprocess_restart"]` and `integration_output=None` compiled with `integration_status: "not_provided"` and `compiled_integration_check_ids: []`. Now refused with `missing_integration_plan` (API and `compile-oracle` CLI).
  - P0-2: `gate_v2` with passing export and omitted `formal_results=None` exited `0`; caller flipping `required: false` with `status: "unknown_timeout"` exited `0`; `compile-oracle --help` had no `--formal-plan` flag. Now `compile-oracle --formal-plan`, `formal-freeze`, `formal-check --subject-digest/--oracle-sha256`, and `gate --format 2 --oracle` strictly reconcile exact frozen formal obligations and reject missing, duplicate, swapped, stale, and `required`-flipped results.
- **Public CLI live stages (`0` repairs, `0` replay calls, `cost_usd: null`):**
  - `plan-acceptance` (`gemma4:latest`): `544`/`1691`/`2235` tokens, `artifact_digest: 098853a708838f13988bc5392243713842ac144790daef538f5a88cd21474988`
  - `plan-verification` (`gemma4:latest`, selective passive P-Stack pins `pstack.principle-prove-it-works` `2ac11df6babf4f17fbc9ea1b163c79c4ee6efbfdc2ef123555c79f96f79ff6a3` & `pstack.principle-test-behavior-not-implementation` `f78945a89702b4b17b6537930a6df3aacfdd561ea22b09b4a78c0fc4ba608c21`): `1067`/`2177`/`3244` tokens, `artifact_digest: 85f778e619ae00459193b81295fb1a41d86c5efee8eeb7311c562e3275231cf7`
  - `plan-integration --require-landed` (override `qwen2.5-coder:14b`): `777`/`937`/`1714` tokens, `scenario_count: 2` (`INT-scenario1`, `INT-scenario2`), `artifact_digest: 441ac8a2b6e081f1999ddf7c3b6309ad55ebed454f4f28c8dfc0ea2ebb173a89`
  - `plan-formal` ×2 (`gemma4:latest`): `FP-ledger-conservation` (`618`/`917`/`1535` tokens, `artifact_digest: bc5e3c0000796f26aae8fe74cea8fe2a22603c57b30e8403225d094500c3092a`), `FP-ledger-count-monotone` (`591`/`840`/`1431` tokens, `artifact_digest: a22d611d4fce1e065923908840f7338fd3d3440d253edcb92e83f470bd094300`)
  - `explain-failure` (`gemma4:latest`): `784`/`1251`/`2035` tokens, `export_unchanged: true`, `artifact_digest: 3d16aa35d09de7c29ce3b47766a57a7721619517992fb65ae361ad617ed2f479` (fixed pre-existing `BuiltinLocalSanitizer().sanitize` `AttributeError` in `qasensei_v2/cli.py`).
- **Frozen oracle & distinct checks:** `design_sha256: af16e1c297fe7055832efde739900252f0f15a3da0fa8d6574225b3a075c4a31`, `oracle_sha256: 12a90d05b1fe827a5b90034b684eb09edbc127ea51b1cbfedd7dc6d3a4812192`, `distinct_expected_count: 4`, `formal_obligation_count: 2`, `ignored_mandatory_waive_attempts: ["CHK-C1-PERSIST-REQUIRED"]`.
- **Real `installed-package/1` executions (`lineage_status: "verified"`, `--require-lineage`, `source_qualified: false` for wheel-only subjects):**
  - Faulty baseline (`pre_merge`): `failed`, gate exit `1`, `export_sha256: b1e03fca21a477ea76fc365c7809e0bd3a0a9b87da4f89d3ee26a08477cb5423`
  - Good candidate (`pre_merge`): `passed`, gate exit `0`, `export_sha256: 8f02d124517635edbd0d9d2d97f8dd423c11edeee14d77e57ce5865513586c82` (5 passing checks)
  - Separately built landed artifact (`landed`): `passed`, gate exit `0`, `export_sha256: ec202ee536450d5135d0210f81f586a99edc05956b2a7d0da6be59dfba149c56`
- **All 8 installed-CLI negative controls `true`:** `missing_formal_list_held`, `missing_one_formal_held`, `duplicate_formal_held`, `flipped_required_held`, `counterexample_fails_passing_candidate`, `stale_oracle_pin_refused`, `tampered_evidence_refused`, `wrong_export_sha_refused`.
- **ManagerSensei `#120` `delivery_ledger` consumption (`origin/main` `35feb06`, exact unmodified exports):** `good_exact_export` → `verified` (`qa_export_status: "verified"`, `failed_joins: []`); `unverified_export` → `held` (`ledger_qa_export_unverified:OBL-S1-QA`); `failed_export` → `failed` (`ledger_behavioral_check_failed:OBL-S1-QA:C-1`); `wrong_repo` → `held` (`ledger_repository_mismatch:OBL-S1-QA`).

## Configurable persona workflow (`#79`, `#80`, `#81`, `#82`, `#83`)

QA-Sensei packages the built-in `qa-default/1` recipe (`acceptance` →
`verification` → applicable `integration`, with `formal` and `failure-analysis`
retained as separate opt-in roles). Existing standalone offline commands and
`sensei.qa.planner-config/1.0` files remain compatible with no workflow file
required.

- `qa-sensei workflow-explain [--workflow <overlay.json>] [--config <cfg.json>] [--profiles <ids>]`:
  no-call preflight and explain view (`sensei.qa.workflow-plan/1.0`,
  `model_calls_dispatched: 0`). Validates closed `sensei.qa.workflow-overlay/1.0`
  overlays (`base: "qa-default/1"`), trusted relative prompt files (rejects
  absolute paths, `..` traversal, symlinks, non-regular files, > 64 KiB),
  `model` vs `route.model` conflicts, role allowlist (`qa-specialist`,
  `qa-advisor`), stage ID collisions, unknown/forward/cyclic ports, and feed
  targets (accepting `.advice` ports only).
- `qa-sensei plan-workflow [--config <cfg.json>] --story <story.json> --subject <subj.json> --profiles <ids> [--workflow <overlay.json>] [--prior-manifest <workflow-manifest.json>] --out-dir <dir>`:
  executes the ordered effective recipe over the existing stateless transport,
  local sanitizer, validators, and `sensei.qa.stage-output/1.0` envelopes.
  Inserts `qa-advice/1` specialists (`sensei.qa.advice/1.0`, `advisory_only: true`,
  cannot waive mandatory criteria or emit verdicts/commands), emits
  `workflow-manifest.json` (`sensei.qa.workflow-manifest/1.0`), and selectively
  reuses unchanged prior stages (`0` calls) while invalidating only modified
  stages and their descendants.
- `qa-sensei compile-oracle --workflow-manifest <workflow-manifest.json>`:
  verifies exact subject and built-in stage digest bindings (refuses stale/swapped
  manifests) and records non-authoritative `workflow_provenance`
  (`advisory_only: true`, `specialist_digests`, `effective_recipe_sha256`) on
  `sensei.qa.compile-manifest/1.0`.

### Local planner restart

Run `plan-workflow --resume --operation-id <original-id> --out-dir <original-dir>`
with the original workflow inputs. Each durable stage writes its attempt intent
at the model-send boundary and commits the validated outcome before publishing
its per-stage manifest and legacy outputs. The same local writer can recover
the original result after a process exit, including a missing stage manifest;
matching completed or terminal held results do not call the model again.
An interruption before any recorded intent can continue; an intent without a
committed result returns `planner_reconciliation_required`. This means the
provider may already have accepted a request. Preserve the original run and
reconcile it before explicitly starting a distinct operation in a fresh output
directory. This is not an exactly-once guarantee from the provider.

A moved/copied directory is not the live writer. Verified completed stages
can be projected without dispatch by passing
`--resume --operation-id <original-id> --stage-dir <copy> --out-dir <new-projection-dir>`.
Keep the original operation ID and use an absent destination. Substituting a new
ID returns `planner_reconciliation_required` (`run_operation_mismatch`) before
dispatch. This projection cannot resume the original writer. Older complete
manifest/output pairs remain
replayable; an orphan legacy artifact or unprovable unfinished legacy stage
holds rather than inferring that no prior send occurred. Workspace pins and
events are projections of the native outcome and are reconciled without
reappending the same event. The local writer is not a cross-host lease.

Start a new operation with an absent output path. An existing directory,
even an empty one, returns `output_exists`. If recovery reports a linked
or replaced projection, stop all writers and preserve the original directory
and its attempt records. Never delete a link or an intent to force a retry.
An uncertain send still requires reconciliation with the original provider record.

For example, run these alternatives with the same story, subject, contracts,
profiles, and route configuration as the original (append those common flags to
each command):

```sh
# Original writer, including a zero-call replay of a terminal hold.
qa-sensei plan-workflow --operation-id op-workflow-1 --out-dir A-dir --resume

# A new, explicitly reviewed operation; A-dir is not modified.
qa-sensei plan-workflow --operation-id op-separate-2 --out-dir B-dir \
  --prior-manifest A-dir/workflow-manifest.json

# Replay the new operation without passing --prior-manifest again.
qa-sensei plan-workflow --operation-id op-separate-2 --out-dir B-dir --resume
```

For an offline exercise, install the candidate QA wheel in a clean venv. From
outside the source tree, run the installed interpreter with
`-B -m unittest discover -s "$REPO/tests" -p test_planner_stage_manifests_profiles.py -k test_installed_cli_resume_replay_and_tamper_refusal -v`.
The loopback fixture confirms an unchanged Acceptance is not called again, the
new operation runs only Verification and Integration after the known failure,
and repeated replay, a mismatched operation ID, and tampered artifact bytes
produce no model calls.


### Installed `#83` live qualification receipt (`ledger-cli-v2`, `installed-package/1`)

Executed on December 25, 2026 via `tests/qualify_round2_cli.py --mode persona`
against the ordinary installed `qa-sensei` CLI in an isolated virtual
environment (`standalone_manager_absent_during_qa: true`).

- **Wheel SHA-256:** `2e99df5055012b6af13dc25dd77539f5af1791ca3ef2bf3eb09fbca8c6737053`
- **Default `qa-default/1` (NO workflow file):**
  - `workflow-explain`: `0` calls, `["acceptance", "verification", "integration"]`, `effective_recipe_sha256: 62b920f337ffc1ef238b1f592a031352d41c4a86fad362e0a00db1f4c09d6a29`
  - `plan-workflow`: `3` live calls (`acceptance` `gemma4:latest` 2235 tok `a9d5a33f53ad85e0c4385e6d41bed785de036bbd89f9987d1324e24e546c1d6a`; `verification` `gemma4:latest` 2778 tok `9262b02011c7af36c5b665d037127998ab5df8df20cb126332316922915e4b94`; `integration` `qwen2.5-coder:14b` 1541 tok `93dadeb5b96d0b7d71a9ebe0553dda3baee4594c5a8eff93c4c83a5fc77e748a`; `cost_usd: null`), `manifest_sha256: 91c53f8588421278508940a091a80a03b4e0a0a29c79730d380f6170cfbd909e`
  - Zero-call replay (`--prior-manifest`): `replay_total_model_calls: 0`
  - Frozen oracle: `design_sha256: 35e6c784efc4f0ef88d7ea70def426cfa83c867983d7ef827f2bdcaa25901a58`, `oracle_sha256: 4ea3c32fc908053ca5f3b04215d2f2ff9992c3965e2f0bceb5f9fe2109db2ee4`, compiled integration checks `["INT-persistence-landed", "INT-persistence-pre-merge"]`
  - `installed-package/1`: faulty baseline `failed` (exit `1`, `export_sha256: a960cafd8f6037b4e1522d578318f8c0179ea813125608e6a133f102307b598d`); good candidate `passed` (exit `0`, `export_sha256: 7475de518be107a53d9db1f50ea2760024e054578d1cc52a6acdfabae730eea9`)
- **Extended overlay (`edge-cases` `qa-advice/1` before `verification` + `verification` prompt/`qwen2.5-coder:14b` override):**
  - `workflow-explain`: `0` calls, `["acceptance", "edge-cases", "verification", "integration"]`, `overlay_sha256: 00f6f80bdb5290e11e2f54ecc7b98624a2916222c97c8838e1ec08032f379546`, `effective_recipe_sha256: 5cf69c83db056a05f9d8ac7d52790ae1c12b36a15d8e6b0e17d95b4d64e67ef4`
  - Selective invalidation (`--prior-manifest` from default): `reused_stages_from_default: ["acceptance"]` (`0` calls), `executed_stages: ["edge-cases", "verification", "integration"]` (`3` live calls: `edge-cases` `gemma4:latest` 2017 tok `6a13b58f015578dacb5f2886926f88dea6fd2ff4986b2ea46ca8701379268c65`; `verification` `qwen2.5-coder:14b` 2050 tok `cac8ad481c66e24aa016136f3e86c6a5294c8903b26ec4ee5125b5f60eec63d0`; `integration` `qwen2.5-coder:14b` 1778 tok `39b7de7d91d62d23a63becf088ce1de44459f525f0069c44d6fcdf9a8dcef717`; `cost_usd: null`), `specialist_advisory_only: true`, `manifest_sha256: 218495e3842a36b69ecd5c0afd3761ef8191d160ae52b4d8e2d849c7c636cccc`
  - Zero-call replay (`--prior-manifest`): `replay_total_model_calls: 0`
  - Distinct frozen oracle: `design_sha256: 5845ff059312aeb8925c6199256e7931319e37e5e8aa9a5a85dd1561b5fd205c`, `oracle_sha256: 6d4ff1e9c8349c3e2213e00849070c804c00842f2ac26d9cebfa6b7106f49788`, compiled integration checks `["INT-scenario-landed", "INT-scenario-pre-merge"]`
  - `installed-package/1`: faulty baseline `failed` (exit `1`, `export_sha256: a935f3890c23319e54f18a89c3e2c06f6924afd286b8efea149276f7381af05c`); good candidate `passed` (exit `0`, `export_sha256: dfafef7a3f533cb90439febce2bf2d5c473590fdc7f60584ce27cc4e561e5b4d`)
- **Negative controls (all `true`):** `config_conflict_refused`, `forward_port_refused`, `invalid_feed_refused`, `invalid_role_refused`, `prompt_traversal_refused`, `stale_workflow_manifest_refused`, `unknown_stage_refused`.

### Optional route compatibility and accounting

A local host can scope a QA invocation with
`qasensei_v2.planner.route_boundary.route_boundary(resolver, grant_sha256=...)`.
The resolver is an explicitly supplied, side-effect-free callable. It receives
a `sensei.qa.route-resolution/1` request for the native stage route, selected
provider and model, transport, endpoint profile, origin, options and required
capabilities. It returns `sensei.qa.route-compatibility/1` with status
`verified`, `request_sha256` (the canonical request digest) and the separately
approved `grant_sha256`. The host must issue that response only for the exact
current grant and supported route. Unknown and changed bindings stop the
operation before transmission. QA maintains credential lookup and dispatch.
Compatibility-only resolution under the adapter returns
`credential_present: null` because it skips credential lookup. When native
resolution requires credentials, QA checks them after compatibility passes.
A compatible route can still hold for missing credentials.

This option requires a durable native workflow output directory. QA permits
one request per selected stage and binds the exact filtered HTTP request or
native CLI stdin, route and grant to the native attempt before dispatch. The
native supported adapters supply transport, deadlines, response limits and
process ownership. HTTP redirects and ambient proxy routing are disabled on
this path. Post-dispatch uncertainty retains the unsettled original intent.
An unsuccessful native process start is recorded as `not_sent`. The opt-in
path suppresses automatic repair sends. The standalone path retains native
repair behavior. Route compatibility alone supports native CLI routes under
their existing native controls. It verifies the admitted stdin and executable
profile. The separate outbound privacy adapter requires its screened API path
and holds native CLI routes before launch because provider-side context and
wire bytes are outside QA's inspection.

Completed attempts retain a private, redacted `usage_record` keyed to the
original QA request and native attempt. Replaying a receipt contributes once,
and separate attempts can share the same logical request ID.
`qasensei_v2.planner.usage_receipts.reconcile_usage` preserves unavailable
units and applies optional versioned decimal USD rates as estimates. An HTTP
rejection, including an authentication or permission denial, records the
delivery outcome and leaves billing and token usage unknown.
Inspect the original native attempt for unsettled delivery. Disable the route
compatibility scope for new operations. Replay an admitted operation with
its original grant and approved route.
