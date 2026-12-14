# Dependency and native-independence audit checklist

This is an audit starting point for [TST-10](https://github.com/CompleteTech-Infrastructure/scion-recreation/issues/157), not an acceptance report. Re-run it for each candidate and integrated revision. Record the revision, environment, commands, exit status and relevant output; record unavailable or failed checks explicitly. Do not infer runtime independence from a manifest or a passing checksum.

## Tracked lineage

- `go.mod` declares the module, required versions and generator tools. `go.sum` records Go module checksums; it is not a license inventory.
- `toolchain.lock.json` records the selected graph, module provenance and artifact hashes, direct runtime and generator roots, and the offline environment. Its graph can include test or generator dependencies; it is not a claim that every selected module ships at runtime. `Makefile` and `tools/check_toolchain.py` define the current build/test entrypoints and tool checks.
- The lock is a recorded snapshot, not proof of installed binaries, license terms, or actual process behavior. Review changes to the manifest, lock, tool commands and native entrypoints together.

Run this offline consistency check from the repository root using Python 3. It checks only that the two tracked manifest files match the lock's recorded hashes and that each selected path/version has a provenance record. It does not resolve modules, verify artifact contents or establish the correctness of provenance.

```sh
python3 - <<'PY'
import hashlib
import json
from pathlib import Path

lock = json.loads(Path('toolchain.lock.json').read_text())['go_dependencies']
errors = []
expected_files = {'go.mod', 'go.sum'}
if set(lock['module_files_sha256']) != expected_files:
    errors.append('module_files_sha256 must contain exactly go.mod and go.sum')
for name, expected in lock['module_files_sha256'].items():
    actual = hashlib.sha256(Path(name).read_bytes()).hexdigest()
    if actual != expected:
        errors.append(f'{name}: hash mismatch')
selected = {(m['path'], m['version']) for m in lock['selected_graph']}
provenance = {(m['path'], m['version']) for m in lock['provenance']}
for path, version in sorted(selected - provenance):
    errors.append(f'{path}@{version}: missing provenance')
if errors:
    raise SystemExit('\n'.join(errors))
print(f'manifest hashes match; {len(selected)} selected modules have provenance records')
PY
```

If this fails, investigate and update the lock through its designated ownership process; do not simply replace hashes without reviewing the dependency change. The lock's own graph and provenance claims require separate verification against retained artifact evidence.

## Remaining audit work

- [ ] Inventory licenses and notices for each selected module and applicable tool from the actual versioned source artifacts; record license files, versions, obligations, missing artifacts and review decisions. Distinguish runtime, build, test and generator use. Do not assume license terms from module names or hashes.
- [ ] Inventory actual process and service dependencies for each native operation, including executable invocation and configuration; distinguish development/migration Git use from native operation. Trace the relevant tracked source and record paths and revision.
- [ ] Exercise the implemented native operations in an isolated environment without Git available, recording setup, commands, outputs and limitations. A missing product operation or toolchain is a gap, not a pass.
- [ ] Inspect native storage and transfer paths for permanent full-repository mirrors, packfile negotiation and undisclosed Git implementations; record scope, evidence and any unexamined paths. A source search alone cannot prove absence.
- [ ] Repeat applicable checks on the integrated revision, link the evidence and assess both issue criteria before closing TST-10.
