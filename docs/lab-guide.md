# Lab guide

A 45-minute workshop exercise. All cases are synthetic; do not load a
real memory image for this exercise.

1. Run `sample-critical.json`. List what is now unrecoverable if the
   host was rebooted, and which single artifact would have saved most.
2. Mark `memory_image_acquired` and `injected_code_checked` as
   implemented and re-run. How does the penalty shrink, and why?
3. Run `sample-watch.json`; close its five evidence gaps on paper in
   the order you would work them on a live case.
4. Add a `credential_dumping` finding to `sample-thorough.json`. Why
   does the triage score stay 100, and is that the right behaviour?
5. Score a past case of your own from memory and use `--fail-below 65`
   as a case-review gate.
