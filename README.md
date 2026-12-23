# ferrixd-connection-service

The directory service for [ferrixd](https://github.com/ferrixd/ferrixd):
servers whose operators opted in announce themselves here and can be listed
publicly. **Nothing is implemented yet.**

## The contract

What servers send, and what this service has to check, store and delete, is
defined by the
[reporting protocol](https://github.com/ferrixd/ferrixd/blob/main/docs/reference/reporting-protocol.md)
in the ferrixd repository, version 1. The client side ships with ferrixd
1.13. The protocol is documented there only, so that it cannot drift apart
between two repositories; this repository names the version it implements.

Why it is built that way:
[ADR 0008](https://github.com/ferrixd/ferrixd/blob/main/docs/adr/0008-reporting-protocol.md).

A change either side needs is made in this order:

1. a pull request against the protocol document in `ferrixd/ferrixd`;
2. the service, which must accept the old version for as long as supported
   ferrixd releases send it;
3. the server.
