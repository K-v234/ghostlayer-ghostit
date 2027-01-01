"""M4.3 Linux event-name mapping: an OFFLINE measurement tool.

It computes candidate file-activity values beside the locked 17-feature vector, from the event names the Linux agent really sends (write, rename, unlink, entropy_read),
and reports what input each candidate has. It changes no live file, threshold, model or baseline; nothing live imports it; it makes no detection claim. Visibility is not
detection. Linux only: Windows is a separate specification."""
