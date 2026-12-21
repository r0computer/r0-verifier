# @r0computer/verifier

Verifies attestation documents from confidential-computing servers, in the browser and in Node.js. It checks the
hardware report (AMD SEV-SNP or Intel TDX) against the CPU vendor's certificate chain, checks that the measured code
matches a release signed in the public Sigstore transparency log, binds the server's encryption keys to that report,
and returns a step-by-step report of what passed and what did not.

r0 uses it to check, in your browser, the sealed servers that answer your messages before anything is sent to them.

## Install

```sh
npm install @r0computer/verifier
```

## Quick start

```js
import { Verifier, VerificationError, fromHex } from '@r0computer/verifier';

const verifier = await Verifier.create();          // default trust roots and policy
const doc = new TextEncoder().encode(documentJson); // the attestation document the server returned
const nonce = fromHex(nonceHex);                    // the fresh random nonce you sent with the request
const pin = { repo: 'org/release-repo', project: 'org/release-repo' }; // the signed release you expect

try {
  const report = await verifier.verifyV3(doc, nonce, pin);
  console.log(report.verifiedFacts);                // measurements, keys, platform versions
} catch (e) {
  if (e instanceof VerificationError) console.log(e.report.failedStep()); // which layer failed, and why
  else throw e;
}
```

## API

- `Verifier.create(config?, policy?)`: builds a verifier. `config` selects where release configs are trusted from,
  `policy` sets trust roots, signing keys and the freshness window (seven days by default).
- `verifier.verifyV3(doc, nonce, pin)` and `verifier.verifyV3At(doc, nonce, pin, date)`: verify a document now or
  at a given time. Both resolve to a `VerificationReport` with `steps` (one per layer: envelope, quote, platform,
  provenance, keys) and `verifiedFacts`, or throw `VerificationError` carrying the partial report.
- `@r0computer/verifier/sev`: `authenticateSev(evidence, now)` checks an AMD SEV-SNP report's signature chain alone.
- Helpers: `fromHex`, `toHex`, `parseReference`, `parseRegister`, `parseExpectedSevSnp`, `parseExpectedTdx`,
  `formatMeasurement`, `certPubkeyFP`, `hpkePublicKeyFP`, and the format constants.

## Security notes

- Always send a fresh random nonce and pass the same bytes to `verifyV3`; a report without your nonce can be a replay.
- A passing report proves what code the hardware measured; it does not cover physical attacks on the server or the
  data centre. Read the report's steps, not just the absence of an exception.
- Vendor certificates and the transparency-log trust root are fetched or embedded as configured; keep the package up
  to date so revoked keys and new firmware floors are known.

## Licence

Apache-2.0 (see LICENSE). Modified by r0, 2026; the original copyright notices are kept.
