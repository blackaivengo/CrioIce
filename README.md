# CrioIce

**Security monitoring for Windows, by CrioSoft LLC.** CrioIce looks at every process running on
a PC and gives each one a plain verdict, with the evidence behind it: is it part of Windows, who
signed it, where did it come from, and is anything about it wrong?

CrioIce is the "ice" to [CrioFire Private Firewall](https://github.com/blackaivengo/CrioFire)'s
"fire": a separate product on the same stack (C#, .NET 10, x64 and ARM64, Windows 10 and later,
Windows Server included).

> **Status: phase 5 of 6, in development.** CrioIce reads, judges and alerts, and an administrator can
> suspend, end, quarantine, allow and block from the command line. By default it does nothing by itself
> (`Response:Mode` is `Monitor`), and its threat data is only starting. Do not rely on it as
> protection. See [the roadmap](#roadmap).

## What it does so far

- A Windows service (`crioice-svc.exe`, service name `crioice`) inventories the running
  processes every few seconds.
- For each process it reads the program path, command line, parent, account, session, integrity
  level and start time, then inspects the program file once: SHA-256, version details,
  Authenticode signature (in the file or through a Windows security catalog), where the file is,
  and whether it was downloaded from the internet.
- It gives each process one of six verdicts, with reasons:

  | Verdict | Meaning |
  | --- | --- |
  | System | Part of Windows: signed by Windows and in the Windows folder |
  | Trusted | Validly signed by a known publisher |
  | Signed, unknown publisher | Validly signed, but CrioIce has no rating for the publisher yet |
  | Unsigned | No valid signature |
  | Suspicious | Something is wrong: a tampered or revoked signature, a Windows program's name in the wrong place, a program file that is gone |
  | Malicious | Known bad: the file or its signing certificate is in CrioSoft's signed threat data |

- A command line tool (`crioice.exe`) shows the result. It talks to the service over a local
  named pipe (`\\.\pipe\crioice`) and needs no administrator rights.

## Command line

```
crioice status                 How the service is doing and the count per verdict
crioice list                   Every running process with its verdict
crioice list --unsafe          Only processes that are not from a safe source
crioice list --verdict <name>  system, trusted, signed-unknown, unsigned, suspicious, malicious
crioice inspect <pid>          Everything known about one process, with the reasons
crioice drivers                Every running kernel driver
crioice drivers --flagged      Only drivers that are vulnerable, malicious or not signed
crioice alerts                 What CrioIce has alerted on, newest first
crioice held                   Processes CrioIce suspended that wait for a decision
crioice quarantined            Files in quarantine
crioice decisions              Programs allowed or blocked on this PC

# From an administrator prompt (these change something and need the service):
crioice suspend <pid>          Freeze a process until it is resumed or ended
crioice resume <pid>
crioice end <pid>
crioice quarantine <pid>       End every process running that file, move the file to quarantine
crioice restore <id>           Put a quarantined file back where it was
crioice delete-quarantined <id>
crioice allow <pid | sha256>   Never alert on this exact program file
crioice block <pid | sha256>   End this program whenever it starts
crioice unlist <sha256>        Remove an allow or block decision
```

Add `--json` for scripts. Add `--local` to inspect directly with your own rights instead of
asking the service: handy before the service is installed. Without administrator rights, `--local`
cannot read other accounts' processes and lists them as "Not inspected".

## Desktop app

`crioice-ui.exe` shows the same inventory with a dashboard (how the PC looks, a count per
verdict, what to look at first), a process list with filters, search and a parent-child tree,
and a details window per process. You can end a process from its details window or by
right-clicking it; CrioIce asks first, and never ends Windows' own critical processes. It follows Windows' light or dark setting, with a switch in
the top right corner. If the service is not running it says so and offers to inspect directly.
Start it with `--local` to inspect directly from the start, or `--sample` to see made-up
processes covering every verdict.

## Build and test

Needs the .NET 10 SDK on Windows.

```powershell
dotnet build CrioIce.slnx -c Release
dotnet test --project tests/CrioIce.Tests -c Release
```

Try it without installing anything (from an elevated terminal to see every process):

```powershell
src\CrioIce.Cli\bin\Release\net10.0-windows\crioice.exe list --local
```

Run the service for development from an **administrator** terminal, and query it from any other
terminal:

```powershell
src\CrioIce.Service\bin\Release\net10.0-windows\crioice-svc.exe
crioice status
```

Install it as a real service (administrator; an installer comes in phase 6):

```powershell
sc.exe create crioice binPath= "C:\full\path\to\crioice-svc.exe" start= auto DisplayName= "CrioIce"
sc.exe start crioice
```

Remove it again with `sc.exe stop crioice` and `sc.exe delete crioice`.

## What CrioIce can and cannot do

CrioIce works in user mode, without a kernel driver. It sees a process moments after it starts,
not before, and from phase 5 it can suspend, stop and quarantine, but it cannot keep a file from
running its first instructions. Malware that already has administrator rights can interfere with
any user-mode monitor. CrioIce's verdicts are evidence, not guarantees, and it works beside
Microsoft Defender rather than replacing an antivirus.

A valid signature proves who signed a file, not that the file is safe.

## Privacy

Nothing about the PC leaves it. The only connection CrioIce makes is a plain download of the
public threat-data file from this repository's GitHub releases, every six hours; set
`ThreatData:AutoUpdate` to `false` in the service's `appsettings.json` to switch that off. The service answers only local, signed-in users, and it does not show an
ordinary user the command lines of other accounts' processes (Windows does not either).

## Layout

| Project | What it is |
| --- | --- |
| `src/CrioIce.Core` | Process reader, file inspector, signature check, trust classifier, local API |
| `src/CrioIce.Service` | `crioice-svc.exe`, the Windows service |
| `src/CrioIce.Cli` | `crioice.exe`, the command line |
| `src/CrioIce.App` | `crioice-ui.exe`, the desktop app: dashboard, process list and tree, process details |
| `tools/CrioIce.DataTool` | `crioice-data.exe`, CrioSoft's tool that builds and signs threat-data packages (not shipped) |
| `threat-data` | The source lists of the threat data, and the license status of each source |
| `tests/CrioIce.Tests` | Unit tests, and read-only tests against the real Windows they run on |

## Roadmap

1. **Inventory** (done): service, local API, process snapshot, hashing, signature and origin checks, six verdicts, command line.
2. **See it** (done): the desktop app with dashboard, process list and tree, process details.
3. **Threat data** (done): signed threat-data package, known-malware hashes and signers, vulnerable-driver check.
4. **Behaviour** (this phase): the service sees every process the moment it starts, scores it against
   heuristic rules (where it runs from, what it claims to be, who started it, what it was told to do),
   judges it Suspicious from 30 points and raises an alert. Still to come: a learning period, and
   tuning the points against real PCs.
5. **Response** (this phase): suspend, resume, end and quarantine; allow and block lists by SHA-256;
   three response modes (`Monitor`, `Balanced`, `Strict`, set with `Response:Mode` in the service's
   `appsettings.json`); a data folder only SYSTEM and administrators can write. Still to come in this
   phase: the same actions in the app, protection of the service itself, and the link with CrioFire.
6. **Ship**: vulnerable-software check, reports, localization, installer, security audit, signed alpha.

## License

CrioIce will use the same model as CrioFire: source-available under the PolyForm Noncommercial
License 1.0.0 with CrioSoft's additional permissions, free for personal use, with paid licenses
for businesses. The license files are not in this repository yet; until they are, all rights are
reserved by CrioSoft LLC.

Website: <https://crioice.net> (coming). Contact: <support@criosoft.com>.
