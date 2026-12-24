# releases/

Nothing here is a shipped release. A zero-byte `ebpf-for-windows.msi` used to sit here as a placeholder; it was removed because an empty installer could be mistaken for a real one. Real release files are built by the signed release flow (see `docs/customer-verification.md`) and are never kept as empty placeholders. Anything placed here must be a real file with a hash in `SHA256SUMS`.
