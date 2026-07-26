# Bundled Java CICFlowMeter (optional)

Drop your built CICFlowMeter distribution here — the folder should end up
looking like:

```
tools/CICFlowMeter/
├── bin/
│   ├── cfm.bat      (Windows)
│   └── cfm.sh       (Linux/Mac)
├── lib/
│   └── ...
└── ...
```

If a valid `bin/cfm.bat` or `bin/cfm.sh` is found here, the backend uses it
automatically — no `CICFLOWMETER_JAVA_HOME` environment variable or `.env`
entry required. This is the easiest setup for anyone freshly cloning the
project.

This folder is git-ignored (except this file) since Java distributions are
large binary artifacts that don't belong in version control — each person
running the project should build/drop their own copy here, or point
`CICFLOWMETER_JAVA_HOME` at wherever theirs already lives instead.

If this folder is empty, PCAP upload will return a clear setup message
telling you to configure one of the two options — Flow CSV upload works
either way, with no dependency on this at all.
