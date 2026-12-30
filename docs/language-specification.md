# Program contract

The contract describes the intended release. See the roadmap for the smaller first milestone.

1. Execute a trusted source file as __main__ once per session. Top-level Python may create resources, import packages and compute constants. Importing a guarded module alone never starts simulation.
2. Inside the standard main guard call `run(receive)` once. Any statically resolvable name is valid. The callback accepts one packet. Calling run captures a reference, never a sample execution. In compiler and simulator launcher mode, collect registrations and reject zero or multiple calls before processing. In direct script mode, run consumes simulation input synchronously and rejects a second call if reached. The first milestone requires a single top-level guarded call as the final statement so duplicates are caught statically. Reject nested registration and async callbacks.
3. Freeze configuration at registration. Reject later changes to captured values. Give each packet fresh locals and a mutable packet view. Module resources persist for the session. A dropped packet does not undo earlier explicit counters.
4. Evaluate expressions in Python order, including short circuiting and early returns. Every reachable callback path must return exactly one decision. Helpers may return ordinary supported values. A decision is terminal at the callback boundary. No implicit forwarding or implicit fallthrough.
5. On send, validate the selected target port, finalize edits and emit exactly one frame. On drop, emit none. Multicast, recirculation and multiple callback stages are deferred.

The same control flow must be usable as plain Python in tests. Invalid programs fail during validation even if one test packet avoids the invalid branch. Diagnostics refer to the original file. The generated P4 is an inspectable build artifact.
