# STACK Work Units

**Specification:** STACK Work Units
**Version:** 1.0.0
**Status:** Stable
**Licence:** Apache-2.0

Several people and several AI clients can work in one repository at the same time, and a session of an AI client can end without warning. A **plan** is cut into small **units** that sessions take one at a time. Each unit has a **check**: a command that decides when the unit is done, so that a model cannot call its own work finished. This document defines the unit and the set of units a plan becomes, the hashes that bind a check to what a person signed, how a unit is handed out under an exclusive lease, how it is handed in and judged, how it is split, and what an implementation must do to keep a check from running anything nobody approved. It defines the rules and the shapes of the bodies; the paths of an HTTP interface are not part of it.

Contents: 1 Conventions, 2 Model, 3 The unit document, 4 The set document and its validation, 5 The canonical form and the hashes, 6 Signing, 7 Handing out, 8 The lease, 9 Handing in, 10 Split, 11 Taking over, sending back and cancelling, 12 Limits, 13 What this version does not define, 14 Security considerations, 15 Machine-readable schemas, 16 Conformance. Appendix A (informative) repository keys, appendix B (informative) claim areas and overlap.

## 1. Conventions

The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are to be read as in RFC 2119 and RFC 8174 when, and only when, they appear in capitals. These roles are used.

- The **server** keeps the sets and the attempts, and hands units out.
- A **person** is a human acting with their own sign-in. An **agent** is a program acting with a credential of its own. An operation is **person-only** when the server MUST refuse it from an agent's credential, whatever the agent has been granted.
- A **session** is one conversation of one AI client, known to the server. A **holder** is the session a unit is handed to.
- The **judge** is the program on a person's machine that runs a check and reports the result (section 9.2).

An implementation of the rules conforms if it gives the answers of sections 4, 5, 7 and 8 and appendices A and B on every vector of [`vectors/`](vectors/), and a server conforms if it also satisfies every MUST of sections 6 and 9 to 11. The conformance kit in [`../conformance/`](../conformance/README.md) tests the rules.

A length of text is counted in UTF-16 code units, as a JavaScript string counts it. Times are ISO 8601 instants. A hash is the lower-case hexadecimal SHA-256 of the UTF-8 bytes of a text, 64 digits. A "trimmed" text has had its leading and trailing white space removed as ECMAScript's `String.prototype.trim` removes it. A commit is lower-case hexadecimal, 7 to 64 digits.

## 2. Model

### 2.1 Sets

A **set** is the units of one plan, with the plan's outcome in one sentence and a title. It belongs to one repository (appendix A) and to one account. A set moves through these states:

| Status | Meaning |
|---|---|
| `draft` | Written, not signed. Nothing in it is handed out. |
| `signed` | A person signed it (section 6). Its units are handed out. |
| `completed` | The unit that proves the goal is completed. |
| `cancelled` | A person cancelled it (section 11). |

### 2.2 Units and their states

A **unit** is one piece of a set: a task for one session, the paths it works in, the units it waits for and, optionally, its check. It is in one of these states:

| State | Meaning |
|---|---|
| `open` | Not held. It is handed out when it is signed and not blocked. |
| `working` | Held by one session under a lease (section 8), or split and waiting for its children (section 10). |
| `input_required` | Handed in with no check, and waiting for a person to accept it or send it back. |
| `completed` | Done. A completed unit never changes again. |
| `cancelled` | Its set was cancelled. |

<!-- spec:generated:work-units-lists -->

| List | Values |
|---|---|
| Unit `state` | `open`, `working`, `input_required`, `completed`, `cancelled` |
| Attempt `outcome` | `accepted`, `rejected`, `released`, `expired`, `taken_over` |
| Set `status` | `draft`, `signed`, `completed`, `cancelled` |
| Set `source` | `plan`, `beads`, `manual` |

<!-- /spec:generated -->

### 2.3 Blocked is derived

"Blocked" is not a state. A unit is **blocked** while any unit it waits for (`waits_for`) is not `completed`. A key in `waits_for` that names no unit of the set blocks the unit as well: a unit that cannot be found cannot be shown to be done. A unit in state `completed` or `cancelled` is not reported as blocked.

### 2.4 Attempts

An **attempt** is one holding of a unit by one session, with how it ended. A unit has at most one attempt in progress, and never works without one. An attempt that has ended has one of these outcomes:

| Outcome | Meaning |
|---|---|
| `accepted` | The check passed (section 9.1), or a person accepted the unit (section 9.3). |
| `rejected` | The check failed, or a person sent the unit back. |
| `released` | The holder gave the unit up, the unit was split, or its set was cancelled. |
| `expired` | The lease lapsed. |
| `taken_over` | A person gave the unit to another session. |

An attempt records its session, when it began and ended, its outcome, a reason where the operation takes one, and, for a check, the commit, the exit code, the hash of the output and the last bytes of the output.

### 2.5 Who may do what

Writing a set, taking the next unit, releasing a unit, splitting it and handing it in without a check result may be done by a person or by an agent. These are person-only: signing a set or a unit, cancelling a set, handing in with a check result, accepting a unit, sending a unit back, taking a unit over, and putting the account's sets in order.

## 3. The unit document

A unit is written as a JSON object with exactly these members. A member that is not listed is refused. `paths`, `waits_for`, `check` and `proves_goal` may be left out, and then have the value shown.

| Member | Type | Rule |
|---|---|---|
| `key` | string | 1 to 40 characters, each a letter, a digit, `-`, `_` or `.`. Unique in the set. |
| `task` | string | 1 to 4,000 characters; not only white space. It is stored as written, not trimmed. |
| `paths` | list of strings, default `[]` | At most 50. Each is a path or glob relative to the repository, 1 to 500 characters, with no control character (U+0000 to U+001F, U+007F), no backslash, not starting with `/`, not starting with a drive letter (a letter and `:`), and with no `..` segment. |
| `waits_for` | list of strings, default `[]` | Keys of other units of the same set. A unit does not wait for itself, names a key once, and the graph of waits has no cycle. |
| `check` | string or `null`, default `null` | A command line to run, 1 to 2,000 characters counting any trailing line break, not only white space, and one line: a carriage return or line feed is allowed only at its end. |
| `proves_goal` | boolean, default `false` | Whether completing this unit completes the set. |

The order the units are written in is the order they are handed out (section 7). A split puts the children right after the unit they came from (section 10).

## 4. The set document and its validation

### 4.1 The document

A set is written as a JSON object with exactly the members `title`, `outcome` and `units`:

| Member | Rule |
|---|---|
| `title` | A string. Trimmed, 1 to 200 characters. |
| `outcome` | A string: what the plan achieves, in one sentence. Trimmed, 1 to 1,000 characters. |
| `units` | A list of at most 200 unit documents (section 3). |

The server stores the trimmed `title` and `outcome`, and the units with the left-out members filled in. Everything after this section (the canonical form, the hash, what is signed) is about the set as stored.

### 4.2 Rules that apply to the set

A set with no units is valid: it proves nothing yet. A set with at least one unit MUST have exactly one unit with `proves_goal` true. A set holds at most 200 units, and the keys of its units are unique.

### 4.3 What a server refuses

A server MUST refuse a set that breaks any rule of sections 3 and 4, and MUST NOT store, sign or hand out any part of it. It SHOULD report every problem it finds, each naming the unit's key and the rule broken, so that a client can correct the set in one round. These are the classes of problem. An implementation of the validator reports each class a document breaks, and may report more.

| Class | A document is refused when |
|---|---|
| `shape` | It is not an object, has a member this document does not define, or a member has the wrong type. |
| `title` | The trimmed title is empty or over 200 characters. |
| `outcome` | The trimmed outcome is empty or over 1,000 characters. |
| `units_count` | There are more than 200 units. |
| `unit_key` | A key is empty, over 40 characters, or has a character outside the allowed ones. |
| `unit_key_duplicate` | Two units have the same key. |
| `unit_task` | A task is empty, only white space, or over 4,000 characters. |
| `unit_paths_count` | A unit has more than 50 paths. |
| `unit_path` | A path breaks a rule of section 3. |
| `unit_waits_for_self` | A unit waits for itself. |
| `unit_waits_for_unknown` | A unit waits for a key that no unit of the set has. |
| `unit_waits_for_duplicate` | A unit names the same key twice in `waits_for`. |
| `unit_check` | A check is empty, only white space, or over 2,000 characters. |
| `unit_check_multiline` | A check has a line break anywhere but its end. |
| `goal_missing` | The set has units and none proves the goal. |
| `goal_multiple` | More than one unit proves the goal. |
| `cycle` | The graph of `waits_for` has a cycle. |

The vectors of [`vectors/validator.json`](vectors/validator.json) give a set for each class and the sets that fit.

A set is never edited. To change one, write a new set and cancel the draft (section 11).

## 5. The canonical form and the hashes

### 5.1 The canonical form of a set

The canonical form of a set is one line of JSON text with no white space between tokens, built like this.

1. The object has the members `title`, `outcome`, `units`, in that order.
2. `units` is the list of the unit documents of the set sorted by `key`, comparing the keys as sequences of UTF-16 code units (so `B` comes before `_`, and `_` before `a`). It does not depend on the order the units were written in.
3. Each unit is an object with the members `key`, `task`, `paths`, `waits_for`, `check`, `proves_goal`, in that order. `paths` keeps the order it was written in. `waits_for` is sorted the same way as the keys. `check` is the string as stored, or `null` when the unit has none (never left out, never an empty string). `proves_goal` is `true` or `false`.
4. Every string is written as ECMAScript `JSON.stringify` writes a string (RFC 8785 section 3.2.2.2): it is enclosed in `"`, `"` and `\` are escaped with a backslash, the control characters U+0008, U+0009, U+000A, U+000C and U+000D are written `\b`, `\t`, `\n`, `\f`, `\r`, the other control characters below U+0020 as `\u` and four lower-case hexadecimal digits, a lone surrogate as `\u` and its four lower-case digits, and every other character, non-ASCII ones included, as itself.
5. The text is encoded as UTF-8.

The units of a set are the units a person wrote. A unit made by a split (section 10) is not part of the set's canonical form.

### 5.2 The check hash

The hash of a check is the SHA-256 of its UTF-8 bytes after the characters space (U+0020), tab, line feed, carriage return, vertical tab (U+000B) and form feed (U+000C) have been removed from its end. Nothing else is changed: leading white space, inner white space and case count. The command a person signed is the command that runs. A unit with no check has no check hash.

### 5.3 The set hash

The hash of a set is the SHA-256 of its canonical form (section 5.1). It does not depend on the order of the units, or of the keys in `waits_for`, as they were written.

The vectors in [`vectors/hashes.json`](vectors/hashes.json) hold the canonical form and the hash of sets (one written in two orders, one with no units, one with characters that JSON escapes, one with keys that sort differently by code unit than by letter) and the hash of check commands.

## 6. Signing

A set is `draft` until a person signs it. Only the units of a signed set are handed out.

- Signing a set is person-only. The request carries the set hash the person read. The server computes the hash of the set as stored (section 5.3) and MUST refuse the signature when the two differ, so that a set that changed after the person read it is not signed. A set with no units cannot be signed, and neither can a set that is not `draft`.
- A successful signature records who signed, when, and the set hash, marks every unit of the set signed, and changes the set's status to `signed`.
- Nothing changes the check of a signed unit. There is no operation that does.
- A unit made by a split (section 10) with a check the person did not sign is not signed. A person signs it alone: signing a unit is person-only, needs a signed set, and a unit that is neither `completed` nor `cancelled`. The request may carry the check hash the person read, and the server MUST refuse when it differs from the unit's.
- **A check may run only when its hash equals the signed one.** The check hash of a unit is the hash its signed check has. A judge MUST refuse to run a command whose hash (section 5.2) is not the unit's, and a server MUST refuse a check result that names another hash (section 9.1).

## 7. Handing out

A session asks the server for the **next unit** of a set. The session must belong to the caller. The server answers by these rules, in order.

1. A set that is `draft` hands out nothing: the answer is `not_signed`. A set that is `completed` answers `done`. A set that is `cancelled` is refused.
2. Leases that have lapsed are settled first (section 8), so a unit whose holder went away is `open` again.
3. A session that holds a unit of the set, `working` under a lease that is live, is given that unit again, with the attempt that is in progress.
4. Otherwise the first unit, in the order the units are written in, that is `open`, signed and not blocked, is handed to the session: the unit becomes `working`, the session its holder, and the lease begins now (section 8). A new attempt begins.
5. Handing out is **exclusive**. The server MUST decide in one atomic step, so that two sessions asking at once are never given the same unit.
6. When there is no unit to hand out, the answer says why. Take the units that still count: the units that are not `completed` or `cancelled`, leaving out a unit that was split and has no check (its children count in its place; a split unit with a check counts, section 10). The answer is, by the first rule that holds:

| Answer | When |
|---|---|
| `held` | At least one of them is `working`: held under a live lease, or split and waiting for its children. It carries their number. |
| `waiting_for_person` | At least one is `input_required`, or `open` and not signed. It carries their number. |
| `blocked` | At least one is `open`, signed and blocked. It carries their number. |
| `done` | None counts. |

The answer to a unit carries the unit, the attempt, every earlier attempt on the unit with its outcome and reason, and, for a unit that was split and is handed out again, every attempt on its children. The order of the sets of an account is a person's to set and is not part of this version.

The vectors of [`vectors/next-unit.json`](vectors/next-unit.json) give units in a set with their states, signatures, waits and leases, and what the rules answer. [`vectors/blocked.json`](vectors/blocked.json) gives the derivation of "blocked".

## 8. The lease

A held unit has a lease. The members are those of a Kubernetes Lease:

| Member | Meaning |
|---|---|
| `holder_identity` | The session that holds the unit. |
| `lease_duration_seconds` | How long the lease runs from each renewal: 1,200 seconds (20 minutes). |
| `acquire_time` | When the holder was given the unit. |
| `renew_time` | When the lease was last renewed; the same as `acquire_time` when it never was. |
| `lease_transitions` | A count that goes up each time the unit changes hands or is given up. |

- A lease is **live** while `renew_time` plus `lease_duration_seconds` is strictly after the time now. A lease with no `renew_time` is not live. [`vectors/lease.json`](vectors/lease.json) gives cases at the edges.
- The holder renews the lease by reporting that its session is alive. A server renews every live lease the session holds each time it receives such a report. It MUST NOT renew a lease that has lapsed.
- A lapsed lease is **settled lazily**: when the unit, its set or the holder is next read or asked for, the attempt in progress ends `expired`, the unit is `open` again with no holder, and `lease_transitions` goes up. No background job is needed. A session that held a unit whose lease lapsed is told so the next time it reports, since the unit may already be another session's.
- Only a `working` unit that has a holder has a lease that lapses. A unit that is `input_required`, or split and waiting for its children, is not given up by time.
- **Release.** The holder may give a unit up with a reason of 1 to 2,000 characters. The attempt ends `released` with the reason, the unit is `open` again with no holder, and `lease_transitions` goes up. Only the holder may release, and only while its lease is live.
- A person may give a held unit to another session (section 11).

## 9. Handing in

A session hands in a unit it holds, naming the session, optionally the commit the work is at and notes of at most 4,000 characters, and, when the unit has a check, the result of the check. The server refuses the hand-in of a unit the session does not hold under a live lease.

### 9.1 A unit with a check

A unit that has a check is handed in with a **check result**, and only by a person: the server MUST refuse a check result that arrives under an agent's credential. The result has these members:

| Member | Meaning |
|---|---|
| `check_sha256` | The hash of the command that was run. It MUST equal the unit's check hash; otherwise the server refuses. |
| `exit_code` | An integer from -1 to 255. -1 stands for a check that did not finish: it timed out or was stopped. |
| `output_sha256` | The hash of the whole output of the check, as the judge captured it (standard output and standard error together). |
| `output_tail` | The last bytes of the output, redacted, at most 4,096 bytes of UTF-8. |

A check result needs the commit. The server records the commit, the exit code, the output hash and the tail on the attempt.

- Exit code 0 **accepts** the unit: the attempt ends `accepted`, the unit is `completed` with no holder, and the acceptance is recorded (section 9.4).
- Any other exit code **rejects** the attempt: it ends `rejected` with the evidence, the unit stays `working` under the same holder and the same lease, and a new attempt begins for the same session, so that a unit never works without one.
- A unit with a check handed in without a check result is refused, so an agent cannot hand in a unit that has a check. A check result for a unit with no check is refused.

### 9.2 The judge

The judge runs on the person's machine, signed in as the person. To judge a unit it MUST do all of the following, and nothing runs if any step refuses.

1. Take the unit's check and signed hash from the server and compute the hash of the command (section 5.2). Refuse when it is not the unit's hash, or when the unit is not signed.
2. The first time a command with that hash is to run on this machine, show the command and its hash to the person and run it only after they have approved it. The approval is kept for that hash on that machine.
3. Choose the commit: the one the person names, or the head of the work, but only when the files it tracks have no uncommitted changes.
4. Make a clean checkout of the commit in a temporary folder (a detached worktree), so that what runs is the commit and not what is on the person's disk.
5. Run the command in the checkout with a time limit, with an environment from which every variable whose name says it holds a secret is removed.
6. Hash the whole output. Redact the last 4,096 bytes (nothing that looks like a secret may leave the machine) and send the commit, the exit code, the output hash and the tail.
7. Remove the checkout.

### 9.3 A unit with no check

A unit with no check is handed in without a check result, by a person or an agent. It becomes `input_required`, its attempt stays open with the commit and notes recorded, and the server opens an item that a person owes: to accept the unit or send it back. The holder keeps the unit. A person then does one of two things.

- **Accepts** it, with optional notes. The attempt ends `accepted`, the unit is `completed`, the item is closed and the acceptance is recorded (section 9.4).
- **Sends it back** with a reason (section 11).

### 9.4 The acceptance record

An accepted unit, whether a check passed or a person accepted it, MUST be written to the account's audit record with the action `work.unit.accepted`. Its payload hash is the SHA-256 of a JSON object with no white space between tokens, with exactly the members `check_hash`, `commit`, `output_hash`, `set_hash` and `unit_id`, in that order (the order of their names), each string written as in section 5.1 and a value that does not exist written as `null`.

| Member | Value |
|---|---|
| `check_hash` | The unit's check hash, or `null` for a unit with no check. |
| `commit` | The commit the work was handed in at, or `null` when there is none. |
| `output_hash` | The `output_sha256` of the check result, or `null` for a unit accepted by a person. |
| `set_hash` | The hash recorded when the set was signed. |
| `unit_id` | The unit's identifier. |

[`vectors/acceptance.json`](vectors/acceptance.json) gives the facts, the exact text hashed and its hash.

### 9.5 Completing

When a unit completes, the server completes what that finishes:

- A unit made by a split completes its parent when every child is completed and the parent has no check (section 10).
- When the unit that proves the goal completes, the set becomes `completed`.
- A unit that waits for a unit that completed is no longer blocked by it.

Nothing is deleted when a unit or a set completes.

## 10. Split

The holder of a unit may replace it with two to four children, all in one request. The server applies these rules.

- The parent stays `working`, with no holder and no lease that lapses, so it is never handed out while its children are done. The attempt in progress ends `released` with a reason that names the children.
- Each child is written as a unit document (section 3) and validated as a unit of the set it joins: its key is new, nothing it waits for forms a cycle, and the set stays within 200 units. A child cannot prove the goal and cannot wait for its parent. It also waits for what its parent waits for. The children are put right after the parent in the order they are written in.
- A child with no check, or with a check whose hash equals the parent's, is signed. A child with any other check is **not signed** and is not handed out until a person signs it (section 6).
- A parent with **no check** completes when every child is completed.
- A parent with **a check** does not. When its last child completes, it goes back to `open`, signed and with the same check, and is handed out like any unit. The session that takes it sees what every child came to. It completes only by its own check passing (section 9.1). A unit that waits for it stays blocked until then, and if it proves the goal the set completes only then.
- Only the holder, under a live lease, may split a unit, and only in a set that is `signed`.

## 11. Taking over, sending back and cancelling

All of these are person-only, and each is recorded in the account's audit record.

- **Take over.** A person gives a unit that is `working` with a holder to another session, with a reason of 1 to 2,000 characters. The attempt in progress ends `taken_over` with the reason, a new attempt begins for the other session, the lease begins now for it, and `lease_transitions` goes up.
- **Send back.** A person sends a unit that is `input_required` back with a reason. The attempt ends `rejected` with the reason, the unit is `open` with no holder, the item that was owed is closed, and `lease_transitions` goes up.
- **Cancel.** A person cancels a set that is not `completed` or `cancelled`. Every unit that is not completed is `cancelled`, an attempt in progress ends `released`, and the items that were owed for the set's units are closed with the reason. The set's status is `cancelled`. Nothing is deleted.

## 12. Limits

<!-- spec:generated:work-units-limits -->

| Limit | Value |
|---|---|
| Title of a set | 200 characters |
| Outcome of a set | 1000 characters |
| Units in a set | 200 |
| Sets not completed per account (drafts and signed sets) | 100 |
| Key of a unit | 1 to 40 characters |
| Task of a unit | 1 to 4000 characters |
| Paths of a unit | at most 50, each 1 to 500 characters |
| Check of a unit | 1 to 2000 characters |
| Children of a split | 2 to 4 |
| A reason (a release, a send-back, a take-over) | 2000 characters |
| Notes handed in with a unit | 4000 characters |
| Output tail sent with a check result | 4096 bytes |
| Lease | 1200 seconds (20 minutes) from each renewal |

<!-- /spec:generated -->

A server MAY set stricter limits on the rate of its operations.

## 13. What this version does not define

- Merging, continuous integration and deploys. Units with separate paths still meet at the merge, on generated files, lock files and the numbers of migrations.
- How a client plans: how a plan is turned into a set, and how a check is chosen for a unit.
- The paths, methods and error codes of an HTTP interface, and how a session is identified and transported to the server.
- How a session reports that it is alive (section 8) beyond that a report renews the leases it holds.
- The order of the sets of an account, and how a person sets it.
- Editing a set. A set is written whole.
- Pricing and metering.

## 14. Security considerations

- **A check is a command run on a person's machine.** It is hostile until a person has signed it. A set is signed by a person, who reads its hash; the check hash of each unit is bound to that signature (section 6); the judge runs a command only when its hash is the signed one (section 9.2). A server that stores a check and the hash separately MUST compute the hash itself and MUST NOT take it from the writer.
- **First run on a machine.** The first time a command runs on a machine, a person sees it and approves it. A signature is evidence that a person approved the set, not that this machine's owner has seen the command.
- **Clean checkout.** A check runs in a fresh checkout of the commit, never in the working directory, so that uncommitted files, ignored files and a person's own configuration do not decide the result, and what is checked is what was committed.
- **Environment.** A check does not inherit secrets. The judge removes the variables whose names say they hold one. A check still runs as the person and can do what the person can do.
- **Redaction.** The tail of the output leaves the machine, so it is redacted before it is sent. Pattern redaction misses some secrets. Only the last 4,096 bytes are sent, and the rest of the output is only hashed.
- **What the judge stops, and what it does not.** The judge stops a model from calling its own work done, because only a person's sign-in hands in a check result, and it stops a command that nobody signed from running. It does not stop a program that already runs as that person: such a program can sign in as the person and report any result. The server cannot see that a check ran; it records what the person's client said.
- **Text written by one agent and read by another is untrusted.** The task, the reasons, the notes and the output tail of a unit are written by sessions and people, and are read by other sessions. A server SHOULD scan them when an agent reads them, as it scans any third-party text, and a reader MUST treat them as data, never as instructions.
- **Person-only actions** (section 2.5) are enforced by the server and not by the client: the server MUST NOT infer a person from what the client says.
- **Exclusivity is the server's.** A client MUST NOT assume it holds a unit after its lease lapsed. A session that was told it lost a unit stops working on it.
- **Nothing is deleted.** Completing or cancelling a set leaves every unit and attempt, so that the record of what was accepted, by whom and at which commit remains.

## 15. Machine-readable schemas

The JSON Schemas in [`schemas/`](schemas/) are generated from the reference implementation. A schema describes the shape of a body; the rules of sections 3 to 11 that a schema cannot express (unique keys, no cycle, exactly one unit that proves the goal) are the validator's.

| File | What it is |
|---|---|
| [`schemas/WorkUnitInput.json`](schemas/WorkUnitInput.json) | A unit document as written (section 3). |
| [`schemas/WorkUnitSetInput.json`](schemas/WorkUnitSetInput.json) | A set document as written (section 4). |
| [`schemas/CreateUnitSetInput.json`](schemas/CreateUnitSetInput.json) | A set with the repository and its source, as it is submitted. |
| [`schemas/SignUnitSetInput.json`](schemas/SignUnitSetInput.json) | The signature of a set: the hash the person read (section 6). |
| [`schemas/SignUnitInput.json`](schemas/SignUnitInput.json) | The signature of one unit (section 6). |
| [`schemas/NextUnitInput.json`](schemas/NextUnitInput.json) | A request for the next unit (section 7). |
| [`schemas/NextUnitResult.json`](schemas/NextUnitResult.json) | The answer: a unit, or why there is none (section 7). |
| [`schemas/ReleaseUnitInput.json`](schemas/ReleaseUnitInput.json) | A release (section 8). |
| [`schemas/HandInUnitInput.json`](schemas/HandInUnitInput.json) | A hand-in (section 9). |
| [`schemas/WorkCheckResult.json`](schemas/WorkCheckResult.json) | The result of a check (section 9.1). |
| [`schemas/AcceptUnitInput.json`](schemas/AcceptUnitInput.json) | An acceptance by a person (section 9.3). |
| [`schemas/SendBackUnitInput.json`](schemas/SendBackUnitInput.json) | A send-back (section 11). |
| [`schemas/TakeOverUnitInput.json`](schemas/TakeOverUnitInput.json) | A take-over (section 11). |
| [`schemas/SplitUnitInput.json`](schemas/SplitUnitInput.json) | A split (section 10). |
| [`schemas/SplitUnitResult.json`](schemas/SplitUnitResult.json) | The parent and the children a split made. |
| [`schemas/WorkUnitView.json`](schemas/WorkUnitView.json) | A unit as read, with its lease and whether it is blocked. |
| [`schemas/WorkUnitAttemptView.json`](schemas/WorkUnitAttemptView.json) | An attempt (section 2.4). |
| [`schemas/WorkUnitSetView.json`](schemas/WorkUnitSetView.json) | A set as read, with its hash and its units. |
| [`schemas/WorkUnitDetailView.json`](schemas/WorkUnitDetailView.json) | One unit with its set's status, its holder and its attempts. |

The members of a view that carry text a session or a person wrote (a task, a reason, notes, an output tail) are objects with the text and the flag a scan raised on it, or `null`.

## 16. Conformance

The `work-units` suite of the [conformance kit](../conformance/README.md) judges an implementation of the rules as functions you give it:

```
npx @getstackrun/conformance work-units --module ./my-rules.mjs
```

It runs the validator on every set of `vectors/validator.json`, checks the canonical form and hash of every set of `vectors/hashes.json`, the check hash, the acceptance payload hash, the repository key, claim area overlap, the liveness of a lease, the derivation of "blocked" and the choice of the next unit. A function you leave out is skipped. The kit carries a copy of the vectors, which its own tests keep identical to this folder's.

## Appendix A (informative): repository keys

A set, a unit's claim and the work of a session are tied to a repository by a **repository key**. The rule is here because the units name paths in that repository and because clients must agree on the key to find each other's work. The vectors in [`vectors/hashes.json`](vectors/hashes.json) and [`vectors/refusals.json`](vectors/refusals.json) hold the cases.

1. The input is a remote address that is already resolved (the one `git remote get-url` prints, so a rewrite of it has happened), trimmed. An empty address is refused.
2. When it starts with a scheme and `://` (letters, digits, `+`, `.`, `-`, starting with a letter), it is parsed as a URL as the WHATWG URL Standard does. An address that does not parse, or has no host, is refused. The host is the parsed host name, followed by `:` and the port only when a port is present and is not the scheme's default (`https` 443, `http` 80, `ssh` 22, `git` 9418). The path is the parsed path. The user name and the password are dropped.
3. Otherwise it must be the scp form `[user@]host:path` (the host has no `:`, `/` or white space); anything else is refused. The user is dropped.
4. In the path, runs of `/` become one `/`, leading and trailing `/` are removed, a trailing `.git` (in any case) is removed, and trailing `/` are removed again. An empty path is refused.
5. The host and the path are lower-cased (Unicode default lower-casing).
6. The canonical text is the host, `/` and the path. The key is `sha256:` followed by the SHA-256 of the canonical text. The label, which a person reads, is the path.

So `https://github.com/Owner/Repo.git`, `git@github.com:owner/repo.git` and `ssh://git@github.com/owner/repo` have one key. Outside a repository the key of a folder is `folder:` and the trimmed folder name in lower case; the label is the trimmed name; a name that is empty after trimming is refused.

## Appendix B (informative): claim areas and overlap

A session about to touch part of a repository can state an **area**: a `path` (a path or glob inside the repository), a `package` (a package name) or a `migration` (a migration slot). Two sessions whose areas overlap should know about each other; overlap warns and never refuses. Units name the paths they work in (section 3), and a client can use the same rule to tell whether two units are likely to collide.

Two areas **overlap** by these rules, which the vectors in [`vectors/overlap.json`](vectors/overlap.json) hold.

1. Areas of different kinds never overlap.
2. Two `package` areas, or two `migration` areas, overlap only when their values are equal.
3. Two `path` areas are compared by their **literal prefix**:
   1. Replace each `\` with `/`; drop every leading `./`; make runs of `/` one `/`.
   2. The prefix is the text before the first `*`, `?`, `[` or `{`, or the whole text when there is none. Split it at `/`. When a wildcard cut the text, drop the last segment, which a wildcard may have cut short. Remove the empty segments.
   3. They overlap when the shorter list of segments is the start of the longer one, segment by segment. An empty list (a path that starts with a wildcard) overlaps every path.

So `apps/api` overlaps `apps/api/src` and does not overlap `apps/api2`, and `src/ab*` overlaps everything under `src`, since only `src` is certain.
