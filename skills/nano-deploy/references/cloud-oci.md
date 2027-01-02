# Oracle Cloud (OCI)

The product guide is the authority: `docs/getting-started/oracle-cloud.md`
(in the bundle; nano.rs/docs). It covers the Ampere VM, OKE, the bucket, the
policy, and moving from x86 to Arm. This page is what an agent must get right.
Ask before every mutating step. The commands use the operator's own `oci` session.

- **`plan.py` has no OCI prices or shapes.** Size with `--hosts` style inputs or
  the product sizing tables, and say the cost is not estimated.
- **Keys:** the S3 API takes only a **Customer Secret Key**. An API signing key
  gives 403. The secret is shown once: the operator creates it and types it into
  a host-side file. It never goes through the chat.
- **Region:** use the full identifier (`us-ashburn-1`), never `iad`.
- **Bucket:** create it first. nano never creates OCI buckets, because the S3 API
  would put them in the root compartment.
- **Conditional writes:** Oracle's S3 compatibility page does not list
  `If-Match` / `If-None-Match`. Multi-VM nano needs them. Ingest and compactor
  nodes check at startup and stop if the bucket ignores them. Treat that message
  as a hard stop: use a single VM or another store.
- **Single VM:** `--engine spool --tiering oci --tiering-oci-namespace <ns>
  --tiering-region <region> --tiering-bucket <bucket>`.
- **OKE:** `values-nanostore-oci.yaml` (arm64, `oci-bv`). Block volumes are at
  least 50 GB each, so small PVC requests still bill as 50 GB.
