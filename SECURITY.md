# Security policy

## Reporting a vulnerability

Please do **not** open a public issue for security problems.

Report privately through GitHub: **Security -> Report a vulnerability** on this repository
(private vulnerability reporting), or write to <support@criosoft.com>. Include the CrioIce
version, Windows version and architecture, and steps to reproduce.

We aim to acknowledge reports within 3 business days and to agree on a disclosure date with you.

## Scope

In scope: privilege escalation through `crioice-svc` or its local API, ways for a program without
administrator rights to read what the API withholds from it (other accounts' command lines), to
make the service show false verdicts, or to crash or exhaust it, and ways to make CrioIce judge a
file as System or Trusted that is neither.

## What CrioIce cannot do

CrioIce watches from user mode. It sees a process shortly after it starts, not before. Malware
that already runs with administrator or SYSTEM rights can stop or blind any user-mode monitor.
Reports that need administrator rights to begin with are welcome as hardening ideas, but are not
treated as vulnerabilities.

A verdict is evidence, not a guarantee: a validly signed program from a known publisher can still
do harm, and CrioIce is not a replacement for antivirus.
