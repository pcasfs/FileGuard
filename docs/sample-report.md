# FileGuard audit report

    Root: <PROJECT>/.run-demo.eVHLXm/sandbox
    Events: 6
    Baseline etc/ssh/sshd_config [CRITICAL] SSH-11
    Observed etc/ssh/sshd_config [CRITICAL] SSH-11

## Event history

```text
EVT-0001 2026-12-19T23:29:54+0900 [HIGH] REPLACE etc/ssh/sshd_config STALE
  SSH configuration change increased risk
  PermitRootLogin: no -> yes
  PasswordAuthentication: no -> no
  PermitEmptyPasswords: no -> no
  PubkeyAuthentication: yes -> yes
  Current policy: root login allowed, password authentication disabled
  Action: Review the affected SSH settings against your access policy.
  SSH-10: root login=yes, password authentication=no, WEAKENED
EVT-0002 2026-12-19T23:29:54+0900 [CRITICAL] REPLACE etc/ssh/sshd_config APPROVED
  SSH configuration change increased risk
  PermitRootLogin: yes -> yes
  PasswordAuthentication: no -> yes
  PermitEmptyPasswords: no -> no
  PubkeyAuthentication: yes -> yes
  Current policy: root login allowed, password authentication allowed
  Action: Review the affected SSH settings against your access policy.
  SSH-11: root login=yes, password authentication=yes, WEAKENED
  Baseline before decision: 0644 111 bytes mtime=1797690594.259300939 sha256=8b2db33ff3c15f01f92451238fdb7c49827e6f13c72d650d6702f5ebedea6a40
  Reviewed: 0644 113 bytes mtime=1797690594.329802628 sha256=cbc7aa501660f7facdfa4e1f322b88701c7a05bf0a577e58da0920da501e98d2
  Decision: APPROVED uid=1000 time=1797690594 reason=Authorized demo change
EVT-0003 2026-12-19T23:29:54+0900 [HIGH] DECOY READ private/admin_credentials.txt PENDING
  Decoy file read
  Reason: Activity detected on a protected decoy file.
  Action: Investigate the users and processes involved.
  DECOY-01: Protected decoy activity; investigate before drawing conclusions
EVT-0004 2026-12-19T23:29:54+0900 [HIGH] DECOY MODIFIED private/admin_credentials.txt STALE
  Decoy file modified
  Reason: Activity detected on a protected decoy file.
  Action: Investigate the users and processes involved.
  DECOY-01: Protected decoy activity; investigate before drawing conclusions
EVT-0005 2026-12-19T23:29:54+0900 [HIGH] DECOY DELETED private/admin_credentials.txt PENDING
  Decoy file deleted
  Reason: Activity detected on a protected decoy file.
  Action: Investigate the users and processes involved.
  DECOY-01: Protected decoy activity; investigate before drawing conclusions
EVT-0006 2026-12-19T23:29:54+0900 [HIGH] CORRELATION (multiple) PENDING
  Related changes detected
  Reason: A decoy file was deleted shortly after an SSH configuration change.
  Action: Review related events in the same time window.
  PAT-SSH-DECOY: SSH change EVT-0002 followed by decoy deletion EVT-0005 within 10 seconds
```
