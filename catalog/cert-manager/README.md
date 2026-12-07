# cert-manager schema catalog

`v1.21.3/schema.json` is generated from the four official `cert-manager.io/v1`
CRDs. Update it reproducibly with:

```sh
pnpm exec node ./scripts/update-cert-manager-catalog.cjs v1.21.3 ./catalog/cert-manager/v1.21.3/schema.json
```

The generated metadata records the upstream tag, source URL, and SHA-256 of
every input CRD. The schema is conditional so unrelated Kubernetes and Helm
documents remain unconstrained.
