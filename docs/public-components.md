# Public components and CLI trust

## CLI discovery and client trust

The CLI can discover hosted services from the selected platform. Discovery is not
proof that a service is trustworthy. Review the service source and build inputs,
reproduce its measurements and verify its attestation before accepting trust:

```sh
caution verify --service keymaker
caution verify --service key-service
```

On subsequent runs, the CLI shows the trust file, verification time and endpoint.
Press Enter to keep the saved trust if the discovered endpoint still matches.
This does **not** verify the running service again. You can also print the saved
policy, reproduce and verify the service again, or cancel. If the endpoint
changed, reuse is unavailable and Enter cancels. `--no-cache` goes directly to
fresh verification. Updating the trust file still requires confirmation.

To inspect saved trust offline, without discovery, prompts or a build:

```sh
caution verify --service keymaker --print-policy
caution verify --service keymaker --print-path
```

These commands print only the policy JSON or the absolute path of the saved
trust record, respectively. Both work with `key-service` too. The record is
shared by projects using the selected Platform. It is not itself a policy file.
For Keymaker, `KEYMAKER_PCR_POLICY_PATH` or `.caution/keymaker-pcr-policy.json`
can override saved trust. The print flags always inspect the Platform record.

For a matching Keymaker endpoint, choose **Save policy to
`.caution/keymaker-pcr-policy.json`** from the project root to pin a copy of
just the saved policy. Replacing an existing file requires confirmation. The
project copy overrides the global Keymaker policy in the displayed global trust
file. It **does not update automatically** when the global policy changes.
Choose Save again to refresh it.
An explicit `--keymaker-pcr-policy` takes precedence over
`KEYMAKER_PCR_POLICY_PATH`, which takes precedence over the project copy.
This does not create a quorum bundle.

Follow the prompts and use independently verified policies when supplied. Do not
copy trusted measurements from the endpoint being verified. Service trust is
separate from application trust. Use `caution verify` for the application, or
`caution verify -d <deployment-id>` for a particular deployment.

See [quorum creation](org-user-quorums.md) and [holder approval](share-recovery.md)
for using that trust. See [release verification](installation.md#release-verification-and-reproduction)
for checking CLI release bundles.
