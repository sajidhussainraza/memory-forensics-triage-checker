# Contributing

Thanks for improving Memory Forensics Triage Checker. Keep the tool dependency-free (standard library only), offline and read-only. Add or update tests for every behaviour change and run:

```bash
python3 -m unittest discover -s tests
```

Use synthetic data only in samples and tests. Never commit real indicators, keys, memory images or production inventories.
