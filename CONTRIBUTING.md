# Contributing to Packet Walk

Packet Walk is only useful if it is right. A network engineer has to be able to trust every step it shows. So the rules below are mostly about accuracy, and less about code style.

## The golden-trace rule

Every behaviour the simulator shows must be pinned by a **golden trace**: a flow, the expected outcome, and the reason. A pull request that adds or changes forwarding behaviour needs all three of these:

1. **A row in the README trace table.** Give the source → destination, the input (protocol, port, flags), and the expected result in one plain sentence.
2. **A test that encodes that row.** Assert on the outcome and on the step that decides it: which leaf enforced policy, which VNID was used, which rule matched.
3. **A source.** Link the vendor document, configuration guide, or TAC note that shows this behaviour, in the pull request description. If the behaviour comes from your own lab, include the CLI output that shows it.

If the real behaviour varies by platform or release, say so in the step text, and model the default.

## Adding to the ACI pack

- The ACI pack lives in `tech/aci/`. Read [`docs/DEVELOPING.md`](docs/DEVELOPING.md): it lists the cross-file contracts that are easy to break: step IDs, the fixed `web`/`app` node keys, and the demo duplicated in `tech/aci/sample-fabric.json`.
- All policy decisions go through `decide()` in `model.js`. Do not add a second contract check.
- A new step ID needs a `case` in `checkFor()` (the switch command for that step). The tests fail if any step has no command.
- Preset ports come from contracts: use `permit:`, `avoid:`, `replyTo:`, or `portFrom:`, never a fixed `dstPort`. Then a learner's mapped config still gets the right result.
- Bump `?v=N` in `index.html` whenever a JS or CSS file changes.

## Adding a technology or vendor

Follow [docs/TECH-PACK.md](docs/TECH-PACK.md): a pack is a folder under `tech/` that registers itself with the core. `core/contract.test.js` picks it up automatically. Open an issue first to agree on the scope and the first golden traces before you write the model. Vendor command sets (the same technology on NX-OS, EOS, or Junos) are planned. See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Commands shown to learners

Switch commands appear while the packet moves, so treat them like documentation:

- Use commands that work across hardware generations (`show endpoint`, `show zoning-rule`, `show ip route vrf …`), not ASIC-specific ones.
- Set `approx: true` when the syntax differs between releases. The UI then marks the command "Syntax varies by release".

## Code conventions

- Vanilla JS, no build step, no dependencies, no network calls. Everything must work when `index.html` is opened from disk.
- Build the DOM with `createElement` and `textContent`, never `innerHTML`: configurations are user-imported JSON.
- Match the dense style of the file you edit.

## Running the tests

```sh
node --test
```

## License

By contributing, you agree that your contributions are licensed under the [Apache License 2.0](LICENSE).
