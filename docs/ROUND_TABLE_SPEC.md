# Round table hub

Simply Agentic AI's conversation surface is a round table. A person starts with an empty table, chooses who sits there, and every reply is spoken from a seat. The animated table is the conversation. It is not a theme applied on top of a chat transcript.

This draft adds that hub at `/round-table`. The existing command center at `/` is unchanged, so CRM, planner, and tool flows keep working while this is reviewed. Nothing here is deployed.

## What a new person sees

The table has no seats until someone is chosen. The seven built-in teammates are in the picker, and none of them sit down on their own.

| Seat | Role |
| --- | --- |
| Alex | Chief Marketing Officer (CMO) |
| Willow | Language Specialist |
| Ava | Research & Knowledge Curator |
| Orion | Systems Automation & Scale Engineer |
| Sunshine | Sales Specialist |
| Luna | Creative Engineer |
| Atlis | System Integrity Architect |

A custom teammate can be created from the same first screen: name, role, instructions, provider, seat color, and a one or two character avatar.

## Data models

Accounts stay in the existing user store. The hub keeps its own workspace file per person, under the app data directory (`data/round_table/<user>.json`, or `DATA_DIR` when that is set). The file is created empty. It does not copy the legacy roster.

### User

A view of the signed-in account. Not a second password store.

| Field | Meaning |
| --- | --- |
| `id` | Username, the account id |
| `username` | Same username |
| `display_name` | Name shown in the hub |
| `email` | Account email, may be empty |

### Workspace

One workspace per account in this draft. The shape allows more than one table later.

| Field | Meaning |
| --- | --- |
| `id` | `ws_...` |
| `owner_id` | User id |
| `name` | Default `My workspace` |
| `table_ids` | Tables in this workspace |
| `created_at`, `updated_at` | ISO timestamps |

### Table

The place seats and conversations belong to.

| Field | Meaning |
| --- | --- |
| `id` | `tbl_...` |
| `workspace_id` | Parent workspace |
| `owner_id` | User id |
| `name` | Default `My table` |
| `seat_ids` | Seated teammates, in order around the table. Starts as `[]` |
| `active_conversation_id` | The conversation the table is speaking in |
| `created_at`, `updated_at` | ISO timestamps |

### Seat / Teammate

A seat is a teammate at this table. Built-ins and custom teammates use the same record.

| Field | Meaning |
| --- | --- |
| `id` | `seat_...` |
| `table_id` | Parent table |
| `name` | Shown on the seat |
| `role` | Persona title |
| `instructions` | System prompt body for this teammate |
| `provider_id` | `chatgpt`, `claude`, `grok`, `dots`, or `metamuse` |
| `color` | `#rrggbb` ring color |
| `avatar` | Short mark drawn in the seat |
| `builtin_key` | `Alex` and the other catalog keys, or empty for a custom teammate |
| `created_at` | ISO timestamp |

Built-in instructions come from the locked roster: mission, thinking style, goal, and the list of things that teammate will not do. Removing a built-in only unseats them. They stay in the picker. Removing a custom teammate deletes that seat.

### Provider

A plugin in the registry, not a row in the workspace file. The workspace stores the last error string per provider id when a live call fails.

| Field | Meaning |
| --- | --- |
| `id` | Stable plugin id |
| `display_name` | Name in the picker |
| `disclosure_name` | Name used in the AI-generated label |
| `registration` | `live` or `coming_soon`. This does not change when a key is missing |
| `status` | `live`, `coming_soon`, `unconfigured`, or `error` |
| `capabilities` | `streaming` and `tools` booleans |
| `auth` | Which environment variables hold the commercial key, and whether one is configured. The key itself is never returned |

### Conversation

| Field | Meaning |
| --- | --- |
| `id` | `conv_...` |
| `table_id` | Parent table |
| `title` | First prompt, trimmed |
| `created_at`, `updated_at` | ISO timestamps |

The first prompt in a round opens a conversation if the table does not have one yet.

### Message

| Field | Meaning |
| --- | --- |
| `id` | `msg_...` |
| `conversation_id` | Parent conversation |
| `role` | `user`, `assistant`, or `notice` |
| `content` | Text |
| `seat_id`, `seat_name` | Empty for the person at the table |
| `provider_id`, `provider_label` | Set on assistant messages |
| `ai_generated` | True only for model output |
| `disclosure_label` | `AI-generated · ChatGPT`, `AI-generated · Claude`, and the same pattern for the other names |
| `created_at` | ISO timestamp |

Notices are status lines such as "Grok is coming soon. No request was sent." They are not model output and they are not labeled as AI-generated.

### Turn

One user prompt and the round it starts.

| Field | Meaning |
| --- | --- |
| `id` | `turn_...` |
| `conversation_id` | Parent conversation |
| `state` | Last state machine state recorded for the round |
| `seat_id` | Seat the turn started with, then the seat that spoke |
| `prompt` | Trimmed prompt |
| `tool_name` | Reserved for the tool used in the round |
| `handoff_to` | Reserved for the seat a handoff points at |
| `provider_status` | `live` or `error` when a provider was involved |
| `created_at`, `updated_at` | ISO timestamps |

Table notes saved by the `remember_for_table` tool live beside these records (`notes[]`) and are fed back into later system prompts for that conversation.

## State management

Three layers, one direction of truth.

1. The JSON store is the source of truth for the workspace, seats, messages, notes, and the last turn record. Writes are locked per user and replaced atomically.
2. `StateMachine` in `roundtable/state.py` is the only thing that moves a round between the seven states. An edge that is not listed below raises `IllegalTransition` and the round stops with an error instead of inventing a pose.
3. The browser mirrors the events. It does not invent states. Preview motions are a legal walk of the same machine, returned by `POST /api/round-table/preview`, and they never call a provider.

Allowed edges:

| From | To |
| --- | --- |
| `idle` | `turn_assigned` |
| `turn_assigned` | `thinking`, `handoff`, `done` |
| `thinking` | `speaking`, `tool_use`, `handoff`, `done` |
| `speaking` | `tool_use`, `handoff`, `done` |
| `tool_use` | `thinking`, `done` |
| `handoff` | `turn_assigned`, `done` |
| `done` | `idle` |

A normal live reply is `idle`, `turn_assigned`, `thinking`, `speaking`, `done`, `idle`. A tool call inserts `tool_use` and another `thinking` before the seat speaks again. A second live seat is reached through `handoff`. A seat whose provider is not live goes from `turn_assigned` to `handoff` or `done` and never enters `speaking`.

`prefers-reduced-motion: reduce` does not skip states. It skips travel, orbit, and bar motion. The text label for the state still changes.

## Provider plugin interface

`ProviderPlugin` in `roundtable/providers/base.py`.

| Piece | Contract |
| --- | --- |
| `id` | Stable id |
| `registration` | `live` or `coming_soon` |
| `auth` | `ProviderAuth(env_vars, label)`. `resolve(override)` uses a host-supplied commercial key first, then those environment variables. Nothing is hardcoded |
| `capabilities()` | `streaming` and `tools` |
| `status(api_key, last_error)` | `coming_soon` for stubs, even if a key exists. Then `unconfigured` when a live plugin has no key. Then `error` when the last call failed and a key is present. Otherwise `live` |
| `send(request)` | One full response |
| `stream(request)` | Yields `text`, `tool_call`, `done`, and `error` events |

`send` and `stream` on a stub raise `ProviderUnavailable` before any socket. A live plugin raises the same way when no key is configured, before the SDK client is constructed.

The host resolves keys in the route, not in the plugin:

- ChatGPT: the account's saved OpenAI key, then `OPENAI_API_KEY`
- Claude: the account's saved Anthropic key, then `ANTHROPIC_API_KEY`

Model ids come from `ROUND_TABLE_OPENAI_MODEL` (default `gpt-4o`, matching the command center) and `ROUND_TABLE_ANTHROPIC_MODEL` (default `claude-sonnet-5`, the command center's current Claude id).

### Registry

| Id | Registration | API | Streaming | Tools |
| --- | --- | --- | --- | --- |
| `chatgpt` | live | OpenAI commercial API | yes | yes |
| `claude` | live | Anthropic commercial API | yes | yes |
| `grok` | coming soon | Not called. A later plugin would use `XAI_API_KEY` | no | no |
| `dots` | coming soon | No public API wired. Dots is OpenAI's ChatGPT agent feature | no | no |
| `metamuse` | coming soon | No public API wired. Meta's Muse agent | no | no |

The picker and the provider legend show a Coming soon badge for the three stubs. A live plugin with no key shows Needs an API key. A configured live plugin shows Live. A failed call shows Error until a later call succeeds.

Both live plugins expose one local tool, `remember_for_table`. It stores a short note on the conversation. It does not send email, post, or call another service. The table enters `tool_use` only when a live model actually requests that tool.

Every live system prompt says the teammate is an AI, must not claim to be human, and must not send bulk marketing.

## Teammate picker

Empty table (`seat_ids` is empty):

- Headline: "Who sits at your table?"
- Explanation that nobody is seated until the person chooses.
- Seven cards. Each card has a provider menu and "Sit them down". The default provider is ChatGPT. Coming soon providers can be chosen. They sit, and they stay quiet.
- A create form for a custom teammate, on that same screen.

Seated table:

- The animated table is the page.
- "Change seats" opens the same picker plus a control to switch a seat's provider or have them leave.
- "Ask the table" sends the prompt to every seat in order, or to the one seat chosen in "Who answers".

## Frame by frame

The center plaque is the live line. Previous lines sit under the table in "Heard at the table", each assistant line carrying its disclosure label. Holds below are how long a preview frame stays up. A real round holds `thinking` and `speaking` for as long as the provider takes.

### 1. `idle` (900 ms in preview)

Caption: "The table is quiet."

Motion: every seat rests outside the rim. A gold token sits in the center. The table glow is steady.

Reduced motion: the same still layout. No pulsing glow.

### 2. `turn_assigned` (800 ms)

Caption: "{seat} has the turn."

Motion: the token travels from the center to that seat. The seat ring lights in its color. The other seats dim.

Reduced motion: the token appears on that seat with no travel. The ring lights. A text label names the seat.

### 3. `thinking` (1100 ms in preview, otherwise until the first token or tool call)

Caption: "{seat} is thinking."

Motion: three dots orbit the avatar. A wash of the seat color falls across the table.

Reduced motion: three dots stay fixed beside the avatar. The label reads that the seat is thinking. No orbit.

### 4. `speaking` (1600 ms in preview, otherwise while tokens stream)

Caption: "{seat} is speaking."

Motion: bars beside the avatar rise and fall. Words stream into the plaque. The plaque shows `AI-generated ·` and the provider name (`ChatGPT`, `Claude`, `Grok`, `Dots`, or `MetaMuse`).

Reduced motion: bars stay still. Words still appear as they arrive. The AI-generated label is shown the same way.

Preview motions use the line "Motion preview. No provider was called." and the badge "Preview only. No provider was called." They do not use the AI-generated label, because no model wrote them.

### 5. `handoff` (900 ms)

Caption: "Handing off to {next}."

Motion: a comet arcs from the current seat to the next seat.

Reduced motion: no comet. The label names the seat that is taking the turn.

### 6. `tool_use` (1000 ms, or until the local tool returns)

Caption: "{seat} is using a tool."

Motion: a chip labeled with the tool leaves the seat and rests on the rim. The only tool in this draft is "Remember for the table".

Reduced motion: the chip appears on the rim with no travel.

### 7. `done` (800 ms), then `idle`

Caption: "The round is done."

Motion: the token returns to the center. Seats brighten back to rest, then the table returns to idle. The last spoken line stays readable.

Reduced motion: the token is in the center. The done label shows, then the quiet label. No travel.

## HTTP surface

All of these require a signed-in session. Writes require the existing CSRF header.

| Method | Path | Role |
| --- | --- | --- |
| GET | `/round-table` | The hub page |
| GET | `/api/round-table/bootstrap` | User, workspace, table, seats, catalog, providers, messages, frame contract |
| POST | `/api/round-table/seats` | Seat a built-in (`builtin`, `provider_id`) or a custom teammate |
| POST | `/api/round-table/seats/<id>` | Change that seat's provider |
| DELETE | `/api/round-table/seats/<id>` | Leave the table |
| POST | `/api/round-table/preview` | Legal frame list. No provider call |
| POST | `/api/round-table/turns` | Start a round. Body is `prompt` and optional `seat_id`. Response is server-sent events |

Turn events: `state`, `delta`, `notice`, `message`, `tool_result`, `error`, `snapshot`.

## Provider terms and compliance

Commercial API keys only. This hub does not log into consumer products, scrape sessions, or resell access.

Output is labeled on the message itself. Assistant text from a live provider is stored with `ai_generated: true` and a disclosure label that names the provider, and the plaque and the log both show that label. Preview frames are labeled as previews.

### OpenAI (ChatGPT, and Dots later)

Calls go through the OpenAI API with an API key. OpenAI's terms restrict using outputs to develop models that compete with OpenAI, and they restrict representing API output as human-generated. This hub does not train a model on outputs. It does not present ChatGPT text as human-written. The label is `AI-generated · ChatGPT`.

Dots is a stub. There may be no public API for that agent feature. This draft does not script a consumer ChatGPT agent session to imitate one. The seat can still be chosen, and the badge says Coming soon.

### Anthropic (Claude)

Consumer Claude terms restrict resale and automated or bot access without the API. This hub uses the Anthropic API only, with `ANTHROPIC_API_KEY` or the person's saved commercial key. It does not drive claude.ai. The label is `AI-generated · Claude`.

### xAI (Grok)

Stub only. No request is sent to the xAI API in this draft. When a live plugin is added, it will use `XAI_API_KEY` and the same disclosure pattern. Grok's terms can require an AI-generated label. The label reserved here is `AI-generated · Grok`, and it will be shown before any live call is enabled.

### Meta Muse (MetaMuse)

Stub only. There may be no public API. No request is sent. Meta's policies restrict bulk unsolicited marketing and presenting AI output as something a human made. This hub will not send marketing through Muse, and a future live plugin would label replies `AI-generated · MetaMuse`.

## Out of scope for this draft

The legacy command center is still the page at `/`. Pointing the signed-in home at this hub is a follow-up after review. This draft does not merge to `main` and does not deploy.
