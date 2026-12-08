# Public components and CLI trust

## CLI discovery and client trust

The CLI can discover hosted services from the selected platform. Discovery is not
proof that a service is trustworthy. Review the service source and build inputs,
reproduce its measurements and verify its attestation before accepting trust:

```sh
caution verify --service keymaker
caution verify --service key-service
```

Follow the prompts and use independently verified policies when supplied. Do not
copy trusted measurements from the endpoint being verified. Service trust is
separate from application trust. Use `caution verify` for the application, or
`caution verify -d <deployment-id>` for a particular deployment.

See [quorum creation](org-user-quorums.md) and [holder approval](share-recovery.md)
for using that trust. See [release verification](../README.md#release-verification-and-reproduction)
for checking CLI release bundles.
