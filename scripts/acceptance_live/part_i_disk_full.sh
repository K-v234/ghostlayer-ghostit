#!/usr/bin/env bash
# Part I: what the archive writer does when the disk is full. A throwaway container gets a 1 MB tmpfs, the test fills it until writes fail
# with ENOSPC, then runs the real ArchiveWriter against it. Nothing on the live disk or in the running pipeline is touched. No sudo needed.
# Expected: the write raises, no offset is committed, nothing is shipped; after space is freed the held alerts are written once.
main() {
  cd "$(dirname "$0")/../.." || return 1
  local IMG=ghostlayer-ghostit-archive-writer:latest
  docker image inspect "$IMG" >/dev/null 2>&1 || { echo "ABORT: image $IMG is missing"; return 1; }
  docker run --rm --network none --user "$(id -u):$(id -g)" --tmpfs /scratch:rw,size=1m,mode=1777 -v "$PWD/lanes:/lanes:ro" \
    -e SCRATCH=/scratch -e PYTHONDONTWRITEBYTECODE=1 --entrypoint python "$IMG" /lanes/test_archive_diskfull.py </dev/null
}
main "$@"
