# Watching more folders on Windows

By default the Windows agent reports file writes, renames and deletes only in Documents, Desktop, Downloads, Pictures, Videos, Music and OneDrive
folders (on any drive, because the match is on the folder name), plus the canary files. Ransomware that only touches other folders (a data drive,
a project folder, a mapped share) is therefore invisible.

## Add folders
Create `C:\ProgramData\GhostIT\watch_extra.txt` (this folder is writable only by SYSTEM and Administrators), one marker per line:

    # comments are allowed
    \Data\
    \Projects\
    \Shares\

A marker is matched exactly like the built-in ones: as a piece of the file's path (so `\Data\` matches `D:\Data\x.docx` and `E:\Backup\Data\y.txt`).
Rules: starts and ends with a backslash, 6 to 128 ASCII characters, no `*` `?` `/` or `..`, at most 32 markers. Bad lines are skipped.
The file is read once when the agent starts: restart the `GhostITAgent` service after editing, then confirm events appear from the new folder.

## Cost
Every extra folder adds events. Do not list `\Windows\`, `\Program Files\` or `\AppData\`. The sidecar already folds repeat writes of one file by one process
(GHOST_WIN_COLLAPSE_REPEATS), but a build or database folder can still be noisy: add folders one at a time and watch the event rate.

## Paths outside \Users\
Paths outside `\Users\` now lose the `\Device\HarddiskVolumeN` prefix, so their file extensions are no longer cut off by the 64-byte path field.
