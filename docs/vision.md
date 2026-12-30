# Who this is for

Start with a Python frontend for P4₁₆. Grow it into a development environment where a software engineer can model a switch, test packet behavior and diagnose a target rejection without first reading P4. Network engineers should recognize field names and lookup semantics. Automated tools should get stable errors and reproducible artifacts.

A successful first exercise is changing an unknown-destination policy, observing the effect on two frames locally and getting the same results on BMv2. Measure time to a passing example, the number of target concepts a newcomer must learn and whether a failing test identifies the relevant Python line.

One program describes one device's packet processing. Operators supply routes and topology separately. P4Py will expose the schema needed to program tables but will not attempt distributed control, vendor deployment, arbitrary Python execution on a switch or a new hardware backend in the first release.
