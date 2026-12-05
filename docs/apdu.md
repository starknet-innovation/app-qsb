# QSB app APDU protocol

All commands use `CLA = 0xE0`. Integers are big-endian unless marked LE. A
vault is named by its index `v` (4 bytes, below 2^31). The app serves Bitcoin
mainnet only (`net = main`), and derives every vault from the device seed with
the BIP's `bip85` source and the `PQB-v1` profile, which targets pqb's
construction version `v1` (see the README).

| INS    | Command                                         | P1                                   | P2     |
| ------ | ----------------------------------------------- | ------------------------------------ | ------ |
| `0x03` | [GET_VERSION](#get_version)                     | `0x00`                               | `0x00` |
| `0x04` | [GET_APP_NAME](#get_app_name)                   | `0x00`                               | `0x00` |
| `0x05` | [GET_CAPABILITIES](#get_capabilities)           | `0x00`                               | `0x00` |
| `0x10` | [GET_COMMITMENTS](#get_commitments)             | `0x00`                               | `0x00` |
| `0x11` | [GET_VAULT](#get_vault)                         | `0x00` silent, `0x01` show on device | `0x00` |
| `0x12` | [GET_SCRIPT](#get_script)                       | `0x00`                               | `0x00` |
| `0x13` | [GET_DEPOSIT_ADDRESS](#get_deposit_address)     | `0x00` silent, `0x01` show on device | `0x00` |
| `0x14` | [GET_STATE](#get_state)                         | `0x00` summary, `0x01` one record    | `0x00` |
| `0x15` | [PUBLIC_EXPORT](#public_export)                 | `0x00` authorize, `0x01` revoke     | `0x00` |
| `0x20` | [ALLOCATE](#allocate)                           | `0x00`                               | `0x00` |
| `0x21` | [RETIRE](#retire)                               | `0x00`                               | `0x00` |
| `0x30` | [SIGN_DEPOSIT](#sign_deposit)                   | step                                 | `0x00` |
| `0x31` | [SIGN_IN](#sign_in)                             | `0x00` first, `0x80` more            | `0x00` |
| `0x40` | [WITHDRAW](#withdraw)                           | step                                 | `0x00` |
| `0x41` | [REVEAL_READ](#reveal_read)                     | chunk `0x00`–`0x04`                  | `0x00` |
| `0x42` | [MENU_POINTS](#menu_points)                     | `0x00` authorize, `0x01` read, `0x02` stage `r` | `0x00` |

## Conformance

The app claims **derivation compatibility** with the BIP draft 0.2.0. Custody
conformance is a claim about a whole wallet, and the BIP puts most of it on the
host: chain checks before allocation and before a withdrawal, the vault
directory with its journal and markers, and the restoration flow (see the
README). Within one install's history the device does its own part: it records
allocations and disclosures in NVM before publishing a script or releasing
anything, fails closed on unreadable state, and never releases a second,
different disclosure for a vault. That ends with any of: an app update or
reinstall (Ledger erases the app's NVM), a device reset, or the same seed on
another device or app. After that the seed has no trustworthy history on the
device (see [State](#state)).

ALLOCATE skips any index whose vault fails the BIP's DER screen (a commitment
that parses as a strict DER signature), so such a vault is never offered for
funding.

It does **not** verify the three PQB puzzle solutions. Every disclosure is a
**classically bound, quantum-unverified transaction binding**: the co-signature
binds it to the displayed transaction against anyone who can't forge ECDSA, not
against a quantum adversary, and the review says so.

## GET_VERSION

Response: `major (1) || minor (1) || patch (1) || "PQB-v1"`.

Version 0.4.0 adds PUBLIC_EXPORT, `0x6A98`, and a changed SIGN_IN response.
Clients must check this version before decoding SIGN_IN. Version 0.3.0 has no
PUBLIC_EXPORT command; its public reads can rebuild recovery manifests before
upgrading. Withdraw every funded vault before an update that erases local app
records: a manifest is emergency preparation, not a substitute for withdrawal.

## GET_APP_NAME

Response: the ASCII app name, `QSB`.

## GET_CAPABILITIES

No data. Response: one feature byte. Bit `0x01` means GET_VAULT checks a
stored record's root and script hash against seed-derived values before
displaying or returning it. Funding clients must require this bit; older app
builds return `0x6D00` and are unsafe to use for new funding.

## GET_COMMITMENTS

Requires a current [PUBLIC_EXPORT](#public_export) approval (`0x6A98` otherwise).

Data: `v (4) || start (1) || count (1)`, `1 ≤ count ≤ 12`, `start + count ≤ 154`.

Response: `count × 20` bytes, commitments `start..start + count` in root order:
`c[0..109]`, `m_pin[0..12]`, `m_round0[0..16]`, `m_round1[0..16]`, `q`.

Read-only and allowed for any index after approval: a result is not safe to fund unless
[GET_VAULT](#get_vault) reports the vault allocated.

## GET_VAULT

`P1 = 0x00` requires [PUBLIC_EXPORT](#public_export) approval (`0x6A98`
otherwise). `P1 = 0x01` is available without broad approval after the
individual device review.

Data: `v (4)`.

Response: `R (32) || script hash (32) || status (1) || funded (1)`.

`R` is the commitment root, the script hash is SHA-256 of the vault's
4,696-byte locking script. `status`:

| Byte | Meaning |
| ---- | ------- |
| `0` | not allocated by this device (in a seed with history) |
| `1` | allocated |
| `2` | exposed: a disclosure is recorded |
| `3` | retired |
| `4` | unknown: disclosed on the emergency path |
| `5` | reserved: below the high-water mark, no record (retired and dropped) |
| `6` | no history: this seed has no trustworthy record on this device |

`funded` is `1` when a funding output is recorded.
If a stored record's root or script hash differs from the values derived from
the seed, the command returns `0x6A93` before showing or returning its identity
or status. For `P1 = 0x01`, this check follows the initial device consent screen.

With `P1 = 0x01`, the device first asks whether to inspect the requested vault
number, before looking up its stored state. If accepted, it shows the root's fingerprint
(first 8 bytes in four groups, e.g. `6c37 5dd4 d49e 27a6`) and its status, with
a warning unless it is allocated and open for funding. `0x6985` if rejected.

## GET_SCRIPT

Requires a current [PUBLIC_EXPORT](#public_export) approval (`0x6A98` otherwise).

Data: `v (4) || offset (2)`, `offset < 4696`.

Response: bytes `offset..min(offset + 250, 4696)` of the vault's locking script.

## GET_DEPOSIT_ADDRESS

`P1 = 0x00` requires [PUBLIC_EXPORT](#public_export) approval (`0x6A98`
otherwise). `P1 = 0x01` uses its own device review and needs no broad grant.

Data: `v (4)`.

Response: `compressed public key (33) || address length (1) || address (ASCII)`,
the P2WPKH address of the vault's deposit key `dd`.

With `P1 = 0x01` the device first asks permission to inspect the requested
vault number, before reading its stored identity or status. A mismatched stored
root or script hash returns `0x6A93` before any address is shown. The address
is shown for comparison only for a vault that is allocated, never disclosed
and not yet funded (`0x6A94` otherwise). For other vault states, the device
shows an individual vault review before returning `0x6A94`; rejecting either
review returns `0x6985`.

## GET_STATE

Both forms require a current [PUBLIC_EXPORT](#public_export) approval
(`0x6A98` otherwise).

`P1 = 0x00`, no data. Response:
`wallet id (16) || namespace (1) || next_v (4) || records (1) || capacity (1)`.

The wallet id is `SHA256("PQB-v1/wallet" || S(v = 0))[0..16)`, naming the seed
(a BIP-39 passphrase gives another). `namespace` is `0` none, `1` fresh, `2`
unknown. `records` counts this seed's records. In an unknown namespace,
emergency records can have `v >= next_v`; a manifest's `next_v` must then be
raised past every recorded index.

`P1 = 0x01`, data `i (1)`: the `i`-th record of this seed, 251 bytes, as stored
(without the slot's 5 bytes of zero padding):

```text
0x01 || wallet id (16) || v (4) || state (1) || flags (1) || R (32) || script hash (32)
|| funding txid (32, serialization order) || vout (4 LE) || value (8 LE) || sweep input (36)
|| round0 (8) || round1 (9) || picks (3) || B (32) || D (32)
```

`sweep input` is one outpoint (`txid || vout LE`) spent by the sweep that funded
the vault (see [SIGN_DEPOSIT](#sign_deposit)); zero when the funding was first
learned from a withdrawal. Unused fields are zero.

`state`: `1` allocated, `2` exposed, `3` retired, `4` unknown. `flags`: `0x01`
funded, `0x02` disclosure recorded, `0x04` emergency. A host builds the BIP's
portable recovery manifest from these and from GET_SCRIPT.

## PUBLIC_EXPORT

No data. `P1 = 0x00` asks the user on the device whether to share **all PQB
vault data** with the connected computer. Approval permits silent
GET_COMMITMENTS, GET_SCRIPT, GET_STATE, GET_VAULT (`P1 = 0x00`) and
GET_DEPOSIT_ADDRESS (`P1 = 0x00`) for approximately ten minutes, measured by
the app's 100 ms event ticker. It also permits starting a SIGN_DEPOSIT or
WITHDRAW session and starting ALLOCATE. The transaction validation compares
host-supplied outputs with the vault's seed-derived address or script before
the transaction review. It does not extend on reads. The grant is held
only in app memory, so closing the app clears it. `P1 = 0x01` revokes the grant
immediately, without a screen. Rejection clears an existing grant. The timer
starts after the approval screen closes and advances when ticker events are
handled. Entering a blocking review clears the grant before the review begins;
ALLOCATE consumes the grant before its first-use and final reviews. Clients
should handle `0x6A98` by requesting a fresh device approval. This grant is
separate from MENU_POINTS authorization.

Expiry, revocation, renewal, and unrelated reviews discard unfinished
SIGN_DEPOSIT/WITHDRAW matching sessions, so subsequent PREVTX steps cannot
continue without fresh consent. A transaction already approved by its own
review retains that independent signing or disclosure authorization.

## ALLOCATE

No data. Response: `v (4) || R (32) || script hash (32)`.

Requires an active [PUBLIC_EXPORT](#public_export) approval before checking this
seed's allocation state. The grant is cleared when allocation begins because
the following reviews can block the expiry ticker. It then reserves the next
index `v`: `next_v`, or the first index
after it whose vault passes the BIP's DER screen (an index that fails is
skipped for good; `next_v` moves past it). The host must still check that
the returned vault's script was never paid, as the BIP requires. If this seed has no
namespace on the device yet, the device first asks whether the seed has ever
held PQB vaults (on any device or app install):

- **Never used**: the namespace starts fresh at `next_v = 0`.
- **Used before**: the namespace is marked unknown and the allocation refused
  (`0x6A95`): without its history the device can't tell which indices are safe.
  New deposits need a fresh root, such as a new BIP-39 passphrase.

The device then shows the vault number and fingerprint; on approval it records
the vault `allocated`, raises `next_v` to `v + 1` durably, and only then responds. `0x6A96`
when the record table is full, `0x6A95` in an unknown namespace.

## RETIRE

Data: `v (4)`. The device first asks permission to check this index's stored
identity and status. It refuses (`0x6A94`) if the vault has recorded funding but
has not disclosed a withdrawal, so retirement cannot remove its only normal
withdrawal path. For an eligible vault, the device verifies its stored root and
script hash against the seed, then shows the fingerprint, status and a permanent
retirement warning for final approval. Retirement may leave funds unspendable:
the vault can never disclose again, not even an exact retry. In a fresh
namespace the record is then dropped (its index stays reserved below `next_v`),
freeing room. The device cannot determine whether a vault without recorded
funding was funded outside this app, or whether an exposed withdrawal confirmed.

## SIGN_DEPOSIT

Signs with a vault's deposit key: the **sweep** that funds the vault, or a
**refund** from the deposit address. Every input must spend the deposit
address; each previous transaction is streamed and hashed to its txid, so
amounts are proven. Each step is an APDU, selected by `P1`:

| P1     | Step    | Data |
| ------ | ------- | ---- |
| `0x00` | START   | `kind (1) \|\| v (4) \|\| version (4 LE) \|\| locktime (4 LE) \|\| inputs (1) \|\| outputs (1)` |
| `0x01` | INPUT   | `prev txid (32, serialization order) \|\| vout (4 LE) \|\| sequence (4 LE)` |
| `0x02` | PREVTX  | the next bytes (≤ 255) of the input's previous transaction, witness-stripped |
| `0x03` | OUTPUTS | the next bytes (≤ 255) of the serialized outputs, without their count |
| `0x04` | REVIEW  | empty |
| `0x05` | SIGN    | `input index (1)` → `DER signature || 0x01` |

`kind` `0x01` sweep: 1–8 inputs, exactly one output, which must be this vault's
locking script (compared by SHA-256 with the script the device derives). The
vault must be allocated and never disclosed. A vault takes one funding: a sweep
with another txid is accepted only if it spends an input of the recorded sweep,
so at most one can confirm (`0x6A90` otherwise). On approval the funding output
(txid, 0, value) is recorded before any signature is returned.
The stored allocation root and script hash must still match those derived from
the seed; a mismatch returns `0x6A93` before the funding review.

`kind` `0x02` refund: 1–8 inputs, one or two outputs to P2PKH, P2SH, P2WPKH,
P2WSH or P2TR addresses, one of which may return change to the deposit address.
Allowed in any vault state, so payments made after a sweep can be recovered.

Order: START, then for each input one INPUT followed by PREVTX chunks until
its previous transaction is complete, then OUTPUTS chunks, REVIEW, and one SIGN
per input. Signatures are BIP-143, SIGHASH_ALL, RFC 6979, low S. A new START
discards a session; any error ends it, except a SIGN of an input already
signed (`0xB001`), and any other command while signatures are collected ends it.

## SIGN_IN

Signs the QSB service's sign-in challenge (`POST /v1/auth/challenge`) with
BIP-322, as vault `v`'s deposit address, so that address can open a session
with qsb-app. The app signs no other message.

| P1     | Data |
| ------ | ---- |
| `0x00` | `v (4) \|\| message length (2) \|\| message bytes…` |
| `0x80` | further message bytes |

The message is 1 to 512 bytes. Intermediate chunks answer `0x9000` with no
data; a continuation without a first chunk is `0xB001`. After the last byte the
device first asks whether to check this vault index. If the user agrees, the
app checks the challenge, line by line:

```text
QSB Vault sign-in
Origin: <origin>
Address: <vault v's deposit address>
Network: bitcoin-mainnet
Nonce: <lowercase UUID>
Expires: <YYYY-MM-DDTHH:MM:SS.sssZ>
This signature authorizes this session only. It does not authorize a Bitcoin transaction.
```

The origin must be a web origin, `https://host[:port]` in lowercase (plain
`http` only for `localhost` or `127.0.0.1`), so nothing can hide in user info or
a path. Anything else is `0x6A80`. The device has no clock: it shows the expiry
but can't enforce it; the server does.

Allowed for any vault this seed allocated on this device, in any state
(allocated, exposed, unknown or retired, including a retired record that was
dropped), and for any vault of a seed with no history on this device: the owner
may need a session after funding, for example to follow a withdrawal. Refused
(`0x6A94`) only for an index a fresh namespace never handed out. Nothing is
recorded.

The device then shows the origin (so the user can spot a phishing site relaying the
real service's challenge), the vault number and fingerprint, the address and the
expiry. On approval it returns `compressed deposit public key (33) || address
length (1) || address (ASCII) || DER signature || 0x01`, by the deposit key `dd`
over BIP-322's `to_sign` transaction (BIP-143 SIGHASH_ALL, amount 0, RFC 6979,
low S). The host builds the BIP-322 "simple" signature: the witness
`[signature, dd public key]`, serialized and base64-encoded; qsb-app verifies it
with bip322-js in strict mode. `to_sign` spends an output of a virtual
transaction that never exists, so the signature can't be replayed as a spend of
the deposit address.

## WITHDRAW

One disclosure of a vault's secrets and the co-signature, for one withdrawal
transaction `T` with exactly one input, the vault output. Steps, by `P1`:

| P1     | Step    | Data |
| ------ | ------- | ---- |
| `0x00` | START   | `v (4) \|\| version (4 LE) \|\| prev txid (32, serialization order) \|\| vout (4 LE) \|\| sequence (4 LE) \|\| locktime (4 LE) \|\| outputs (1) \|\| round0 (8) \|\| round1 (9) \|\| picks (3)` |
| `0x01` | PREVTX  | the next bytes (≤ 255) of the transaction that created the vault output, witness-stripped |
| `0x02` | OUTPUTS | the next bytes (≤ 255) of `T`'s serialized outputs, without their count |
| `0x03` | REVIEW  | empty |

START is checked before anything else: exactly 8 round-0 and 9 round-1 table
indices in `[0, 108]`, strictly ascending within each round, none in both;
`p0 < 12`, `p1 < 16`, `p2 < 16`. Otherwise `0x6A80`. `T` must have 1–4
outputs (`0xB007` otherwise).

A busy status screen may return `0x6901` without processing START. Host clients
do not resend START automatically: they must repeat their chain and mempool
funding check before another disclosure attempt.

The previous transaction must hash to the outpoint and its output `vout` must be
vault `v`'s script (`0xB006` otherwise). Each output of `T` must be a standard
address with a nonzero amount, and the fee (vault value minus outputs) positive.

From these fields the device builds `T` (scriptSig empty, no witness), then

```text
B = SHA256(T)
D = SHA256("PQB-v1/reveal" || round0 || round1 || p0 || p1 || p2 || B)
z = legacy SIGHASH_ALL digest of T's input, scriptCode = the vault script
```

REVIEW compares this with the vault's record:

| Record | Outcome |
| ------ | ------- |
| allocated | first disclosure |
| exposed, same `R`, script, funding, indices, picks, `B`, `D` | retry: allowed after a fresh approval |
| exposed, anything different | refused, `0x6A90` |
| retired | refused, `0x6A94` |
| not allocated, or reserved | refused, `0x6A94` |
| no history, or unknown | **emergency path**, outside custody conformance |

The device shows the network, vault number and fingerprint, each destination
and amount, the fee, what is disclosed (17 of 109 table secrets, 3 menu
signatures and the co-signature) and the binding warning. The emergency path
adds a page saying it is outside custody conformance and that a withdrawal sent
from another device or install would make this one fatal; it records the
disclosure with the vault's state left `unknown`, so later only the exact same
disclosure can be retried.

REVIEW answers only once the user decides: `0x9000` with no data on approval,
`0x6985` on rejection. The same holds for SIGN_DEPOSIT's REVIEW.

On approval the record (state, funding, indices, picks, `B`, `D`) is written to
NVM before anything leaves; the co-signature is computed by the device over
`z` with the key `d` (RFC 6979, low S, strict DER, `0x01`). A crash after the
write consumes the authorization: the host repeats the exact request.

## REVEAL_READ

`P1` = chunk, no data. Only after an approved WITHDRAW, within 60 seconds.

| Chunk | Data |
| ----- | ---- |
| `0x00` | `s[j]` for the 8 round-0 indices, in order (8 × 20) |
| `0x01` | `w[j]` for the first 5 round-1 indices (5 × 32) |
| `0x02` | `w[j]` for the last 4 round-1 indices (4 × 32) |
| `0x03` | `len (1) \|\| g[p0] \|\| len (1) \|\| g[p1] \|\| len (1) \|\| g[p2]` (menu signatures, DER `\|\| 0x01`; `len` covers both) |
| `0x04` | `len (1) \|\| co-signature (DER \|\| 0x01) \|\| Q (33)` (`len` covers DER and `0x01`) |

Chunks can be read again until chunk `0x04` is read, which ends the approval.
The host must check every preimage and menu signature against its commitment
and the co-signature against `Q`, `q` and `z`.

## MENU_POINTS

The PQB solver needs, per stage, the points `(r⁻¹·x[i])·R` for each menu scalar
`x[i]` and each recovery point `R` of the stage's `r`. They hide the scalars only
under the discrete-log assumption: keep them private to your solver.

`P1 = 0x00`, data `v (4)`: the device asks the user to authorize exporting vault
`v`'s menu points. The authorization lasts until the app exits or another vault
is authorized.

`P1 = 0x01`, data `v (4) || stage (1) || variant (1) || start (1) || count (1)`,
`count ≤ 7`, `start + count ≤ 12` for stage 0 and `≤ 16` for stages 1 and 2.
`variant` is `add_n << 1 | odd`: `R` has x-coordinate `r + n·add_n` and that
y parity. Response: `count × 33` compressed points. `0x6A80` if that `R` does
not exist (for stage 0, `r = 1`, variants 2 and 3 never do), `0x6A97` without
authorization.

`P1 = 0x02`, data `v (4) || stage (1)`, `stage < 3`: the stage's `r` (32 bytes),
which the solver needs with its points. In pqb's construction `v1` it is `1` for
stage 0 and `0x81` for stages 1 and 2; the device reports it so a host need not
assume the construction. It needs the same authorization (`0x6A97` otherwise):
the points already determine it.

Exporting points or `r` does not change any vault's state.

## State

The app keeps, per seed (wallet id), a namespace with the allocation high-water
mark `next_v`, and one record per vault, in 33 NVM slots that are each replaced
atomically (32 records, 8 seeds). Any unreadable slot makes the app refuse every
allocation and disclosure (`0x6A93`).

## Status words

| SW       | Meaning |
| -------- | ------- |
| `0x9000` | OK |
| `0x6985` | Rejected by the user |
| `0x6A80` | Invalid data: an index, pick or field out of range |
| `0x6A86` | Wrong P1/P2 |
| `0x6A87` | Wrong data length |
| `0x6A90` | Conflict: a different disclosure or funding is recorded for this vault |
| `0x6A91` | REVEAL_READ without an approved disclosure, or after it expired |
| `0x6A93` | Persistent state unreadable: allocation and disclosure refused |
| `0x6A94` | The vault's state does not allow this |
| `0x6A95` | No trustworthy history for this seed: no allocation |
| `0x6A96` | No room for another record |
| `0x6A97` | Menu points not authorized for this vault |
| `0x6A98` | Silent public vault data export not authorized or expired |
| `0x6D00` | Unknown instruction |
| `0x6E00` | Wrong CLA |
| `0xB001` | Command out of order |
| `0xB003` | Transaction could not be parsed |
| `0xB004` | Previous transaction does not match the outpoint |
| `0xB005` | An input does not spend the vault's deposit address |
| `0xB006` | Not this vault's locking script |
| `0xB007` | Unsupported transaction layout |
| `0xB008` | Output the device cannot show as an address |
| `0xB009` | Bad amount or non-positive fee |
| `0xB00B` | Signing failed |
| `0xB00C` | Key derivation failed |
