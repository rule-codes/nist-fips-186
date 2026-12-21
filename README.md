# nist-fips-186-5

Use this package to check an ECDSA signature over the curve P-256 (FIPS 186-5, section 6.4.2), such as a passkey's signature in WebAuthn or an ES256 JSON Web Signature.

Class: standard.

Licence: AGPL 3.0 only, or the [commercial licence](https://rule.codes/licence), from €1,000 a year.

## Install

- `.package(url: "https://github.com/rule-codes/nist-fips-186-5", branch: "main")`
- `.product(name: "NIST FIPS 186-5", package: "nist-fips-186-5")`

## Products

- `NIST FIPS 186-5` (library)

## Platforms

- macOS 27
- iOS 27
- tvOS 27
- watchOS 27
- visionOS 27

## Interface

### NIST_FIPS_186_5

- `NIST.FIPS.186` (enum)
- `NIST.FIPS.186.5` (enum)
- `NIST.FIPS.186.5.ECDSA` (enum)
- `NIST.FIPS.186.5.ECDSA.P256` (enum)
- `NIST.FIPS.186.5.ECDSA.P256.Error` (enum)
- `NIST.FIPS.186.5.ECDSA.P256.PrivateKey` (struct)
- `NIST.FIPS.186.5.ECDSA.P256.PublicKey` (struct)
- `NIST.FIPS.186.5.ECDSA.P256.Signature` (struct)
- `NIST.FIPS.186.5.ECDSA.P384` (enum)
- `NIST.FIPS.186.5.ECDSA.P384.Error` (enum)
- `NIST.FIPS.186.5.ECDSA.P384.PublicKey` (struct)
- `NIST.FIPS.186.5.ECDSA.P384.Signature` (struct)
