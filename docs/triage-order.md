# Triage order

Memory work is perishable, so order matters more than tooling:

1. Acquire RAM before reboot or aggressive containment; hash the image
   immediately and start the chain-of-custody record.
2. Process list first (pslist vs psscan delta): hidden processes change
   the whole case.
3. Injected and unbacked executable memory next; extract and preserve
   every region you will later cite as a finding.
4. Network connections from memory: dead C2 sockets exist only in RAM.
5. Credential access (LSASS, SAM, vaults) before any password reset, so
   resets happen from a clean host with full knowledge of exposure.
6. DLLs, handles, persistence and kernel callbacks.
7. Correlate the memory timeline with disk and log timelines last, when
   the volatile facts are already safe.

The checker weights artifacts in roughly this order: acquisition and
injection checks carry the most points because skipping them cannot be
recovered later.
