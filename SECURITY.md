# Security policy

## Reporting a vulnerability

Please report security problems privately using the **Report a vulnerability** button on this
repository's **Security** tab (GitHub private vulnerability reporting). Please don't open a public
issue for a security problem.

Helpful details:

- the version or commit you tested
- steps to reproduce, or a proof of concept
- the impact you think it has

We aim to acknowledge reports within a few working days and will keep you updated until a fix ships.
We're happy to credit you in the release notes if you'd like.

## Supported versions

Only the latest release receives security fixes while the project is pre-1.0.

## Scope

In scope: the gateway itself (`gateway/`), its Docker image, and its default configuration.

Out of scope: `demo/` and `test_attack.py`. They are deliberately vulnerable demo material, such as a
support ticket that contains a prompt injection.
