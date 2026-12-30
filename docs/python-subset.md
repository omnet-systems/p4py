# Python subset

The construction phase may import third-party packages and read configuration. Compilation begins from the registered callable and follows source definitions across modules. Resolve globals, closure constants and bound receivers by identity. Reject missing source, ambiguous bindings and dynamic call targets. Validate both sides of data-dependent branches.

| Context | Accepted goal | Reject with a source location |
| --- | --- | --- |
| Expressions | Constants, locals, field reads, boolean logic, comparisons, supported arithmetic, typed membership | Reflection, eval, runtime strings, unknown calls |
| Branches | if, elif, early return, literal and enum match with a fallback or proven coverage | Structural destructuring, exceptions as control flow |
| Iteration | Constant finite ranges and bounded sequences within the target budget | Recursion, unbounded loops, compiler expansion beyond budget |
| Functions | Helpers, dataclass values, composed objects and statically resolved methods | Dynamic dispatch, generators, blocking I/O, coroutines |
| Writes | Locals, validated packet edits, explicit state operations | Global rebinding, arbitrary shared object mutation |
| Collections | Compile-time dictionaries and tuples, hardware maps for live lookups | Runtime allocation of unbounded lists or dictionaries |

Use annotations only when inference fails. Resolve a function separately for each supported argument shape. Reject recursive cycles with the call path. Preserve alias identity for packet views. If two aliases cannot be tracked across a structural edit, require a fresh field read. Never import a host function into the data plane by silently evaluating it during compilation.

The [compatibility guide](compatibility.md) gives the exact forms and expansion budgets enforced by the release candidate.
