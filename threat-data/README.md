# Threat data sources

The lists CrioSoft builds its signed threat-data package from. One entry per line: a
fingerprint, then a name for it. Blank lines and lines starting with `#` are ignored.

| File | Fingerprint | What it lists |
| --- | --- | --- |
| `malware-sha256.txt` | SHA-256 of the file | Known malware. A running match is judged Malicious |
| `bad-signers.txt` | SHA-1 thumbprint of the certificate | Code-signing certificates known to sign malware |
| `vulnerable-drivers.txt` | SHA-256 of the driver | Vulnerable or malicious drivers (checked from a later version) |
| `sources.txt` | `name \| license \| url` | Where the entries come from: shown to users and required by the licenses |

A source goes in only after its license is confirmed to allow redistribution in a product that
is sold to businesses. Status:

| Source | License | Status |
| --- | --- | --- |
| CrioSoft's own entries | CrioSoft LLC | In use |
| [LOLDrivers](https://www.loldrivers.io) | Apache 2.0 | In use, with attribution: `vulnerable-drivers.txt` |
| [CISA KEV](https://github.com/cisagov/kev-data) | CC0 | Allowed; for the vulnerable-software check |
| [MalwareBazaar](https://bazaar.abuse.ch) (abuse.ch) | Fair use; commercial use may need a subscription | Not used until abuse.ch confirms in writing |

## Building a package

```powershell
# Once: make the key pair. The private key never goes into the repository.
crioice-data keygen --private K:\keys\crioice-threat-data.private.pem --public src\CrioIce.Core\ThreatDataPublicKey.pem

# Every release of the data:
crioice-data build --in threat-data --key K:\keys\crioice-threat-data.private.pem --out threat-data.bin
crioice-data info --in threat-data.bin
```

## Refreshing the driver list

```powershell
Invoke-WebRequest https://www.loldrivers.io/api/drivers.json -OutFile drivers.json
crioice-data import-loldrivers --in drivers.json --out threat-data\vulnerable-drivers.txt
```

## Publishing

`build/publish-threat-data.ps1 -Key <private key file>` builds the package, verifies it and
uploads it as the file of the GitHub release `threat-data` (add `-DryRun` to stop before the
upload). Every CrioIce service looks there every six hours.

A PC uses the package at `%ProgramData%\CrioIce\threat-data.bin`. The service checks the
signature against the public key compiled into it, and refuses a package older than one it has
loaded before.
