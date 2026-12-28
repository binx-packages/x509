# Contributing to x509

Thanks for helping! x509 reads, checks and makes X.509 certificates (RFC 5280) for BinX. The `webauthn` package builds on it.

## Reporting a problem or an idea

Questions and open-ended ideas go to the [discussions board](https://github.com/orgs/binx-lang/discussions), shared by every BinX repository. For a bug or a concrete change, use the issue forms: they ask for what's needed to act on it (the certificate that shows it, in PEM, never with a private key you use, `binx --version`, your system). Search the issues first; it may already be there. A security problem (a certificate accepted that shouldn't be, a crash or a hang on hostile input) goes to GitHub's private [Report a vulnerability](https://github.com/binx-packages/x509/security/advisories/new) form, never a public issue.

## Pull requests

Every change comes with a test, and `./test.sh` passes: it runs the tests, the public test suites among them, and requires every line of the package to run. A change that makes `verify` accept something it refused says which rule of RFC 5280 allows it; `tests/suites_test.bx` lists every case where this package and x509-limbo disagree, and why. `./tools/interop.sh` checks what the package makes with OpenSSL. Format with `binx fmt`, and say what changed in the README. A change that touches speed comes with `binx bench` numbers before and after.

For anything bigger than a fix, open an issue first. One pull request per change.

Everything else (how to behave, what makes a good change) is in the [BinX contributing guide](https://github.com/binx-lang/compiler/blob/main/CONTRIBUTING.md).

## License of contributions

This repository is licensed under the [Apache License, Version 2.0](LICENSE). By sending a pull request, you agree that your contribution is licensed the same way (section 5 of the license), including its patent grant. Only send code you wrote yourself, or code whose license allows it.
