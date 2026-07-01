# Security

This repository is a reference implementation. Review and adapt it before using it as a production authentication factor.

Security-critical defaults:

- confirmation requires `senderAuth.result === "pass"`;
- `unknown` is not accepted;
- only one trusted `Authentication-Results` header is evaluated;
- webhook body headers are not used for sender authentication;
- challenge codes are single-use and time-boxed.

Do not commit:

- provider API keys;
- webhook secrets;
- production inbox addresses if you want them private;
- raw inbound email payloads containing personal data.

Report security issues privately to the repository owner.

