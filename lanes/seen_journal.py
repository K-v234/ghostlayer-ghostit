"""Remembers which ids an archive writer has already written, across restarts (REL-09).

The writers used to keep this only in memory, so after a restart a redelivered message (the offset commit is last) was written
a second time. Ids are appended to a small file after the Parquet file is durable and before the offset is committed; on start the
newest `cap` ids are read back. A torn last line (crash mid-append) is ignored. The file is rewritten when it grows past 3x cap.
"""
import os


class SeenJournal:
    def __init__(self, path, cap):
        self.path, self.cap, self._lines = path, int(cap), 0

    def load(self):
        """Newest ids, oldest first, at most cap of them. Missing or unreadable file -> []."""
        try:
            with open(self.path, "r", encoding="utf-8", errors="replace") as f:
                text = f.read()
        except OSError:
            return []
        lines = text.split("\n")
        if lines and lines[-1] != "":
            lines.pop()                      # torn last line
        ids = [l for l in lines if l]
        self._lines = len(ids)
        return ids[-self.cap:]

    def append(self, ids):
        ids = [i for i in ids if i and "\n" not in str(i)]
        if not ids:
            return
        d = os.path.dirname(self.path)
        if d:
            os.makedirs(d, exist_ok=True)
        with open(self.path, "a", encoding="utf-8") as f:
            f.write("".join(str(i) + "\n" for i in ids))
            f.flush()
            os.fsync(f.fileno())
        self._lines += len(ids)
        if self._lines > 3 * self.cap:
            self._compact()

    def _compact(self):
        keep = self.load()
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            f.write("".join(i + "\n" for i in keep))
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.path)
        fd = os.open(os.path.dirname(self.path) or ".", os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        self._lines = len(keep)
