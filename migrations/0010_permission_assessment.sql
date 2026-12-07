-- Optional AI-generated permission assessment for human-reviewed requests.
--
-- Encrypted at rest under the same envelope machinery as client context
-- (AadContext::RequestAssessment { request_id }) because the assessment
-- summarizes client-supplied context, and purged on the same retention
-- schedule as context_ciphertext.
--
-- assessment_state is NULL when AI assessments are disabled or for
-- auto-resolved requests; otherwise 'pending' -> 'generated' | 'failed'.
ALTER TABLE access_requests
    ADD COLUMN assessment_ciphertext bytea,
    ADD COLUMN assessment_nonce bytea,
    ADD COLUMN assessment_wrapped_dek bytea,
    ADD COLUMN assessment_kek_id text,
    ADD COLUMN assessment_state text
        CHECK (assessment_state IN ('pending', 'generated', 'failed'));
