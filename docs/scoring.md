# Scoring model

## Completeness (0-100)
Eleven artifacts, weights summing to 100: image acquired 15, injected
code checked 12, process list 10, network connections 10, credential
access 10, image hash 8, DLLs/handles 8, persistence 8, chain of
custody 7, timeline 6, evidence preserved 6. Partial earns half;
omitted counts as missing.

## Severity (0-100)
Each finding type has a base severity (credential dumping and rootkit
hooks 95, suspicious DLL 65) scaled by declared severity: low x0.5,
medium x0.75, high x1.0, critical x1.15, capped at 100. Overall
severity is the worst finding plus 8% of the rest, capped at 100, so
the headline finding dominates without extra findings being free.
Bands: CRITICAL >= 85, HIGH >= 65, MEDIUM >= 40, LOW > 0, else NONE.

## Triage score (0-100)
`completeness - severity x (100 - completeness)/100 x 0.3`, floored at 0.

A complete triage scores its completeness even with severe findings:
finding bad things thoroughly is good work. Severe findings on a barely
examined host are penalised, because that host is dangerous and
under-examined. Grade: A >= 90, B >= 75, C >= 60, D >= 40, else F.
Verdict: THOROUGH >= 85, ADEQUATE >= 65, GAPS >= 40, else CRITICAL.

## Evidence gaps
Every non-implemented artifact plus every finding whose evidence was
not preserved. Both lists are printed with fixes and next steps.
