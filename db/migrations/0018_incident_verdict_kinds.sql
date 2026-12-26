-- GIE-08: more reviewed outcomes. benign_admin_activity (real activity by an administrator, a benign training label), needs_more_evidence and duplicate
-- (kept for the record, never used as labels). Existing rows and the suppression learning loop (true_positive / false_positive only) are unchanged.
ALTER TABLE incident_verdicts DROP CONSTRAINT IF EXISTS incident_verdicts_verdict_check;
ALTER TABLE incident_verdicts ADD CONSTRAINT incident_verdicts_verdict_check
    CHECK (verdict IN ('true_positive', 'false_positive', 'unknown', 'benign_admin_activity', 'needs_more_evidence', 'duplicate'));
