# Change Log
All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](http://keepachangelog.com/)
and this project adheres to [Semantic Versioning](http://semver.org/).

## v1.6.0

- Security fix: `ValidateRequest` no longer trusts the `SignedHeaders` field of
  the incoming `Authorization` header to decide which request parts are
  covered by the signature. An attacker who captured one valid signature
  could previously replay it against an arbitrary request (different
  method/body) by renaming which header the `SignedHeaders` list claimed
  carried the signed bytes. The set of signed parts is now derived solely
  from the `Signer`'s own configuration. `ValidateRequest` gains a variadic
  `withHeaders` parameter mirroring `SignRequest`.

## v1.0.0

- Initial implementation
- Slack Badge. Use #hsdp-utilities channel to communicate with the maintainers

[v1.0.0]: https://github.com/philips-software/go-hsdp-signer/v1.0.0...HEAD
