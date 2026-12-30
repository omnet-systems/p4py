# Design record

These decisions guide implementation. Later milestones extend the accepted subset. Until implemented, unsupported constructs must fail explicitly.

| Decision | Reason and cost |
| --- | --- |
| Valid Python, compiler written in Python | Reuse syntax, tooling and local execution. Restrict reachable operations so every accepted program has a finite hardware interpretation. |
| One guarded run call | A server-style callback makes packet arrival implicit. No mandatory class, main wrapper, stage decorator or magic callback name. Multiple policies compose in Python. |
| Full construction, restricted execution | Build resources using ordinary libraries. Construction runs user code, so builds require trusted sources and declared inputs for reproducibility. |
| Methods and composition | Keep policy and data together. Resolve receivers statically to avoid runtime dispatch. |
| Infer types and widen arithmetic | Maintain Python results where representable. Reject an unsafe narrowing even if the user expects wraparound. |
| Protocol attributes and optional values | Reduce manual parsing. Static checks replace implicit reads of absent fields. |
| Explicit hardware maps | A dictionary alone leaves capacity, match kind and update authority ambiguous. |
| Emit P4 source first | Reuse target compilers and make generated code inspectable. No LLVM dependency or reliance on compiler-private IR. |
| Python oracle plus BMv2 comparison | Executing the original function catches lowering errors that a shared IR interpreter could reproduce. This needs two independently tested implementations. |
| Apache-2.0, independent package name | Keep the compiler, runtime and examples together under one license. Review third-party notices before redistribution. |

## Known design pressure

An innocent access to packet.tcp can add parsing work and change which malformed frames are detected. Report inferred parsing paths. Define error handling relative to the declared or inferred parse plan. A wider parser must never silently reinterpret an unsupported format.

A Python method may mutate an object shared by calls. Allow packet writes and named state primitives only. Reject hidden persistent mutation. A build with no legal target representation must fail without moving work to a CPU.
