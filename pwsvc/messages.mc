MessageIdTypedef=DWORD

SeverityNames=(Success=0x0:STATUS_SEVERITY_SUCCESS
Informational=0x1:STATUS_SEVERITY_INFORMATIONAL
Warning=0x2:STATUS_SEVERITY_WARNING
Error=0x3:STATUS_SEVERITY_ERROR
)

MessageId=0x0101 Severity=Informational
SymbolicName=ADP_MSG_STARTED
Language=English
madeByDast ADpassSvc started.
.

MessageId=0x0102 Severity=Informational
SymbolicName=ADP_MSG_STOPPED
Language=English
madeByDast ADpassSvc stopped.
.

MessageId=0x0103 Severity=Warning
SymbolicName=ADP_MSG_REJECT
Language=English
Password for account %1 rejected by rule %2: %3
.

MessageId=0x0104 Severity=Warning
SymbolicName=ADP_MSG_RULE_SKIP
Language=English
Rule %1 skipped: %2
.

MessageId=0x0105 Severity=Warning
SymbolicName=ADP_MSG_WEIGHT_TIE
Language=English
%1. Assign unique weights to rules.
.

MessageId=0x0106 Severity=Error
SymbolicName=ADP_MSG_INTERNAL
Language=English
ADpassSvc internal error: %1
.

MessageId=0x0107 Severity=Warning
SymbolicName=ADP_MSG_PATTERNS
Language=English
Pattern error: %1
.

MessageId=0x0108 Severity=Warning
SymbolicName=ADP_MSG_CACHE
Language=English
Cache warning: %1
.

MessageId=0x0109 Severity=Informational
SymbolicName=ADP_MSG_KNOWNGROUPS
Language=English
Known group aliases reloaded: %1
.

MessageId=0x010A Severity=Informational
SymbolicName=ADP_MSG_KNOWNOU
Language=English
Known OU mappings reloaded: %1
.

MessageId=0x010B Severity=Informational
SymbolicName=ADP_MSG_ACCEPT
Language=English
Password for account %1 accepted (%2)
.

MessageId=0x010C Severity=Informational
SymbolicName=ADP_MSG_DLL_LOADED
Language=English
dastsPwdFilter initialized (password filter loaded)
.

MessageId=0x010D Severity=Error
SymbolicName=ADP_MSG_PPL_BLOCKED
Language=English
ADpassSvc stopped: LSASS runs as a protected process (RunAsPPL) and dastsPwdFilter.dll cannot load as an LSA plug-in - the DLL is not signed for protected processes (Microsoft signing or an EV certificate with the Windows Protection EKU is required). Password rules are NOT enforced on this DC. Remedies: disable RunAsPPL and reboot, or deploy a filter DLL signed for protected processes. CodeIntegrity check: %1
.

MessageId=0x010E Severity=Warning
SymbolicName=ADP_MSG_PPL_PENDING
Language=English
RunAsPPL is configured (%1). After the next reboot LSASS will run as a protected process; the installed dastsPwdFilter.dll is not signed for protected processes and may be blocked, so ADpass rules will not be enforced.
.
