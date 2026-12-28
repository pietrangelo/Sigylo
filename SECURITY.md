# Security

Found a weakness in Sigylo or in the service at https://sigylo.net? Please write to
privacy@sigylo.net (Italian or English) before telling anyone else, or open a
[private security advisory](https://github.com/pietrangelo/Sigylo/security/advisories/new)
on GitHub. Say what you found and how to reproduce it.

In scope: anything that lets someone read, change, keep or destroy a secret they were not
given, learn who sent or received it, run code in the page or the app, or stop the
service for everyone. Out of scope: reports from automated scanners without a working
attack, and the limits written down in [docs/known-limits.md](docs/known-limits.md), unless
you can make one worse than it says.

Please never test against secrets that are not yours, and never flood the live service:
run it locally instead (`bash scripts/e2e.sh`).

One person runs Sigylo: expect a first answer within a week. We will tell you what we think
of it and when it is fixed, and publish an advisory naming you, if you like, once the fix is
out. Nobody who looks for weaknesses in good faith, within these lines, has anything to fear
from us.

Fixes go to the live service and to the latest release of the app; older versions of the app
get none, so update it.
