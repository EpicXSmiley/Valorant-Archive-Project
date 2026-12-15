# PE Binary Analysis — VALORANT-Win64-Shipping.exe (1.08)

Research notes from static analysis of the archived client binary.

## Binary Overview

| Property | Value |
|---|---|
| Size | 121,770,944 bytes (~116 MB) |
| Format | PE64 (x86-64) |
| Image Base | `0x140000000` |
| Sections | 9: `.text`, `.rdata`, `.data`, `.pdata`, `.rodata`, `_RDATA`, `.rsrc`, `.reloc`, `.stub` |
| Imports | **1 total**: `packman` from `stub.dll` |
| Linked libs | libcurl/7.55.1-DEV (statically linked), OpenSSL, UE4 HTTP/SSL modules |

## Section Layout

VA == raw file offset for all sections **except** `.stub`:
- `.stub` section: VA = `0x0761D000`, Raw = `0x07319000`

The single import (`packman` from `stub.dll`) means the entire binary is
packed/encrypted by Vanguard's anti-cheat packer.

## Vanguard Packer Behavior

- `.text` section is **encrypted on disk** — only decrypted at runtime
- Decryption is **lazy/on-demand**: pages are decrypted when the CPU first
  accesses them, NOT all at once
- `stub.dll` (7,743,904 bytes) exports the `packman` function that handles
  unpack/decryption
- `.rdata`, `.data`, `.rodata` etc. are **not encrypted** and readable on disk

### Implications for patching

- Cannot find code cross-references in `.text` from disk or from an external
  process (pages may still be encrypted)
- Cannot patch `.text` externally before the game accesses the target pages
- CAN patch `.rdata` strings externally — they are always mapped and readable
- Cannot use `CREATE_SUSPENDED` — packman integrity-checks `.rdata` during
  unpack and crashes if modifications are detected

## Certificate Pinning Strings (`.rdata`, unencrypted)

| String | File Offset | RVA | Encoding |
|---|---|---|---|
| `sha256//` | `0x0549E028` | `0x0549E028` | ASCII |
| `\t public key hash: sha256//%s\n` | `0x0549E040` | `0x0549E040` | ASCII |
| `;sha256//` | ~`0x0549E050-060` | ~`0x0549E050-060` | ASCII |
| `-----BEGIN PUBLIC KEY-----` | `0x0549DFE8` | `0x0549DFE8` | ASCII |
| `-----END PUBLIC KEY-----` | `0x0549E000` | `0x0549E000` | ASCII |
| `CURLOPT_SSL_VERIFYHOST no longer support...` | `0x0549E1E0` | `0x0549E1E0` | ASCII |

**No actual pin hash values** found in unencrypted sections — they are compiled
into the encrypted `.text` section.

## UE4 SSL Module Strings (`.rdata`, unencrypted, UTF-16LE)

| String | File Offset |
|---|---|
| `LogSsl` | `0x04DE2360` |
| `Certificates/%s/cacert.pem` | `0x04DE25D0` |
| `Certificates/cacert.pem` | `0x04DE2608` |
| `Certificates/ThirdParty/cacert.pem` | `0x04DE2640` |
| `DebuggingCertificatePath` | `0x04DE2688` |
| `bValidateRootCertificates` | `0x04DE2708` |
| `BuildRootCertificateArray` | `0x04DE27C8` |
| **`PinnedPublicKeys`** | **`0x04DE27E8`** |
| `bUsePlatformProvidedCertificates` | `0x04DE2810` |
| `ROOT` | `0x04DE2858` |
| `LogHttp` | `0x04DE28C0` |

The `PinnedPublicKeys` string at RVA `0x04DE27E8` is the UE4 FSslModule config
property name used to look up SPKI pin hashes for a domain.

## OpenSSL Default CA Paths (`.rdata`)

| Path | File Offset |
|---|---|
| `C:\Windows/cert.pem` | `0x05408130` |
| `C:\Windows/certs` | `0x05408120` |

## Config Endpoint Validation

Binary validation at two points:
- Must start with `https://shared.` — string at RVA `0x1AAAB56`
- Must end with `.a.pvp.net` — string at RVA `0x1AAAC15`

This is why the config endpoint URL is `https://shared.valarchive.a.pvp.net`.
