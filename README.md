# Provenry

Provenry is the facts and provenance engine behind Sourcey. It gives the facts
you publish a history anyone can verify from the files alone.

A product composes it with its own record types, policies, trust roots and
adapters. Provenry owns the canonical bytes, the digests and the rules that
bind each release to the one before it. Checking a release needs the files and
the installed composition, and nothing else: no network, no hosted service.

```sh
npm install provenry
```

Node.js 22.12 or newer, ES modules only.

## Example

[`examples/basic.mjs`](examples/basic.mjs) composes a one-adapter instance,
seals a genesis release and verifies it from its files. It ships in the
package:

```sh
node node_modules/provenry/examples/basic.mjs
```

```json
{"bundle_digest":"sha256:78fa2c913c408cf23b606e157be086af340a2b062fe6e2bc2a55fef928aae8f0","release_id":"sha256:bc9094614426c3b2912b43042258f0e39fbf7657a140b88b1db7dfe6848b627f","objects":1}
```

Those digests are the same on every machine, because every input has exactly
one byte form. The last step is the one a consumer runs:

```js
const files = new Map([...sealed.files].map(([path, bytes]) => [path, Buffer.from(bytes)]));
files.set("bundle.json", Buffer.from(sealed.bundleBytes));
const verified = envelope.verify(files);
envelope.assertSuccessor({ descriptor: verified.descriptor, diff: verified.diff, parent: null });
```

The [format contract](FORMAT.md) states the exact byte preimages, verification
stages, mutation boundaries and read limits.

## In production

[Sourcey](https://sourcey.com) seals the releases of its public record of
software companies with Provenry. Each release page lists the release, its
parent, the bundle and the verifier that bind it, for example
[the release published on 28 September 2026](https://sourcey.com/releases/sha256-76028f0d90416b25eef7991f5bf73d65526d789dd5aff1dd1158aef4525d3a09).

## Modules

| Module | Owns |
| --- | --- |
| `primitives` | Canonical JSON, SHA-256 digests, canonical string order, identifiers |
| `identity` | Subject identity transitions: merges, splits, successions and retirements |
| `git` | Exact Git input: a clean checkout at a named commit, merge bases, and blobs read in bounded batches and checked against their object IDs |
| `records/references` | Typed references between records, bound to an exact revision |
| `receipts` | Who may sign what, checked one way for every signed object: keys authorized for purposes inside a validity interval and until a compromise sequence, the one active key a signer uses, Ed25519 over domain-separated bytes, and root-key thresholds. Each registry format adapts its keys onto it unchanged |
| `capture/methods`, `capture/start`, `capture/attempts` | Installed capture methods, the reservation made before any physical capture, and the sealed result |
| `capture/attestation` | Signed attestations of capture attempts, verified against a historical signer registry; `captureAttemptReceiptTrust` is that trust over a registry's keys, and `verifyAttestedCaptures` proves a published set of them |
| `capture/normalize`, `capture/html` | Captured bytes to the normalized text evidence grounds in, re-run by a verifier to check a normalized digest offline: HTML as named sections, text with its lines trimmed, JSON canonicalized, under the profile a product retains; `capture/html` is its memory-bounded parse5 reader, the one module that names parse5 |
| `exchange/records` | One machine exchange sealed for verification: the request a service received (header names only, each credential as its custody handle's digest and its header, form or query carrier, or a signing key's algorithm and the header its signature took), the response it gave and when; never a secret or a cookie |
| `workload/github-actions` | Offline RS256/JWKS and Sigstore verification of GitHub Actions identities, exact attested content and authenticated signing time, for public and private repositories |
| `contracts/publication` | Envelope schemas, change vocabulary and the ownership registry of an instance |
| `publication/envelope` | Sealing and verifying a release: object manifest, change log, diff, descriptor and bundle |
| `publication/changes`, `publication/objects`, `publication/delivery`, `publication/preparation` | Change ordering, release files on disk, content-addressed delivery, and build-then-verify over installed code |

Each module is a subpath export: `import { digest } from "provenry/primitives"`.

The workload verifier takes keys and Sigstore trusted roots supplied by its
caller. It never fetches them or starts work. Verification establishes who
signed which bytes, not whether that workflow is authorized or its claims are
true. The caller must match the returned immutable repository and owner IDs,
signer workflow and commit, initiating workflow and commit, source ref and
commit, trigger, runner environment, run and attempt against its own policy
and challenge. A reusable signer and its initiating workflow are separate
identities; authorization must not confuse them. Ordinary-job tokens retain
their initiating workflow identity without reusable-workflow claims.
Private-instance bundles require an authenticated TSA
timestamp; public-instance bundles require the configured transparency logs.

## Composing an instance

A product composes the engine; it never forks it.

1. Declare the instance's contract identifiers and change vocabulary with
   `publicationEnvelopeSchemas` and `publicationChangeSchema`
   (`provenry/contracts/publication`).
2. Declare what each installed adapter owns with `publicationOwnershipRegistry`:
   its resources, release objects (a trailing `/` owns a subtree) and change
   subject types. Ownership is exclusive, and nothing unowned enters a release.
3. Create the envelope with `createPublicationEnvelope`
   (`provenry/publication/envelope`), naming any composition state files that
   live outside the object manifest.
4. Build a release: `begin(objects)` fixes the object manifest, each adapter
   chains its resource states with `resourceTransitionDigest`, and `seal(...)`
   consumes that draft and produces the change log, diff, descriptor and bundle.
   `writeReleaseFiles` (`provenry/publication/objects`) writes the exact bytes.
5. Verify a release: bounded `readReleaseFiles` reads it back, `verify(files)`
   checks every envelope binding and that an installed adapter owns every
   object, and `assertSuccessor` binds it to the parent that
   `publicationParent(descriptor)` names once `verifyPublicationDescriptor` has
   proven that descriptor. Adapters then verify their own semantics.

`tests/envelope.test.ts` is the executable reference: a neutral two-adapter
fixture that seals, verifies and chains releases through the public API alone,
and forges every binding to prove verification refuses it.

## Guarantees

- `digest(value)` covers canonical JSON: NFC text, keys in code-unit order, and
  no value without a single byte form. File and change-log digests cover their
  exact bytes. `tests/primitives.test.ts` pins a canonical preimage against an
  independent SHA-256.
- Canonical inputs are finite JSON scalars, dense arrays and plain objects with
  enumerable data properties. Sparse arrays, accessors, proxies, class instances,
  symbols, cycles and more than 256 nested containers are rejected. Normalized
  keys cannot collide. No getters or `toJSON` methods execute during encoding.
- Each envelope file has exactly one valid byte form. Verification rejects a
  noncanonical envelope rendering even when its file declarations are rebound.
  The transport-only `verifyFiles` check also enforces canonical bundle bytes:
  the bundle cannot declare itself, so this closes its otherwise unlisted file.
- Envelope JSON is compact canonical JSON followed by one newline; the change
  log uses the same encoding per line, including adapter payloads. Object bytes
  belong to adapters and are preserved exactly. A file cannot also be a directory.
- Releases form a chain: genesis is sequence one, each successor names its exact
  parent at the next sequence, and policy time never moves backwards.
- Sealing and verification are pure. They never touch the filesystem, so they
  run wherever records are checked; file access lives in `publication/objects`.
- Engine source and tests name no product. `tests/boundary.test.ts` enforces
  their imports and vocabulary, so any product can compose the engine without
  inheriting another's names.

Contract identifiers, signature domains and signature purposes are signed
bytes. Once evidence is signed under one, it never changes.

## Files on disk

`writeReleaseFiles` validates the whole tree and stages every write before
replacing a build directory. It restores prior output if installation fails;
writers to the same directory must be serialized. This is a build operation,
not an atomic swap for a live serving directory. `declareTree` hashes files
through bounded streams instead of retaining every input byte in memory.

`readReleaseFiles` applies default file and byte limits. Products with larger
releases must supply an explicit `PublicationReadLimits` budget and provision
memory for the complete file map. Returned buffers remain mutable; admission
and custody must verify the exact bytes they use.

## What verification covers

`createPublicationPreparation` returns the installed verifier's typed result
alongside the delivery it checked. A product can retain that interpretation for
one publication operation without repeating full verification per member.
Historical artifacts must still be interpreted by their exact bound verifier;
changing envelope encoding requires a coordinated current-release cutover.

The installed composition and its trust roots are inputs to verification.
Envelope verification proves byte closure, ownership, identities and successor
bindings. The product's own validators establish what its records mean, under
its own policies and its own interpretation of evidence. A hosted platform may
orchestrate them without becoming another authority for their schemas or
canonical encoding.

## Development

Run `npm ci && npm run verify` to typecheck, lint, test, build and check every
package export. The verify step also packs the package, installs it in a
separate project and runs the example against the installed bytes. See
[contribution guidance](CONTRIBUTING.md), [security reporting](SECURITY.md),
the [release procedure](RELEASING.md) and the [changelog](CHANGELOG.md).

Provenry follows semantic versioning. Before 1.0, a minor version may change
the public API. Signed contract identifiers and encodings never change for a
published release, and product installations pin exact versions.

Provenry is released under the [MIT license](LICENSE).
