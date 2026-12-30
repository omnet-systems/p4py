# Values and range checks

Infer a mathematical integer interval per expression. Literals start as singleton intervals. An unsigned field of width w spans 0 through 2**w - 1. Provide explicit widths such as u3, u9 and u48. Keep bool distinct from numeric values. MAC is a 48-bit address. IPv4Address and IPv6Address use standard Python address values with network-order serialization. Port is a target-validated scalar. Zero is distinct from a miss.

For addition sum the lower and upper bounds separately. For subtraction use left.min minus right.max and left.max minus right.min. Narrow ranges on comparisons and join by union at merges. Widen operands before emitting an operation. Reject unrepresentable signedness or width on the chosen target. No implicit truncation. Future explicit wrapping_add and saturating_add use the destination width and require tests at both boundaries.

For example, TTL starts in [0,255]. Returning on TTL <= 1 leaves [2,255]. Subtraction yields [1,254], safe for assignment. An unconditional increment yields [1,256], so writing back to TTL fails.

Map.get and optional protocol reads produce T or None. A check against None narrows aliases until a potentially invalidating mutation. Reading a field before proving presence is an error. Dataclass fields serialize in declaration order. Map entries return value snapshots. Reject storing a live packet reference in a persistent resource.
