# Fictional operator declaration check, v1

Run `python3 tests/operator_plan/check.py tests/operator_plan/fictional.json` and
`python3 -m unittest discover -s tests/operator_plan -p 'test_*.py' -v`.
The checker accepts only the v1 shape shown in the example. It checks distinct,
nonempty declared pool names for node, regional and authority, the declared route,
and a positive finite integer queue limit. The maximum integer is a checker
representation bound, not a recommended operational setting.

These checks illustrate the independently scalable component pools described in
`docs/decisions/source_inventory.md` (R48), the route in
`api/proto/objects.proto`, and finite scheduling queues in
`api/proto/workflows.proto`. Pool names are fictional labels: distinct labels do
not prove separate deployment, scaling or isolation. The route declaration does
not enforce traffic routing or failure behavior. The queue number does not prove
admission control. This checker does not inspect storage, identities, emulator
settings, clouds, or a deployment plan, and cannot establish security or release
readiness. It is an operator discussion aid, not completion of #86. The external
prompt-package service catalog is not tracked in this checkout (see
`docs/acceptance/G0.md`).
