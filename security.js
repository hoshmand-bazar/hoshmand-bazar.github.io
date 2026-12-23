
SELECT
    grantee,
    privilege_type,
    is_grantable
FROM information_schema.role_table_grants
WHERE table_schema = 'public'
  AND table_name = 'user_roles'
ORDER BY grantee, privilege_type;
function hookInputs() {
  document.addEventListener('input', e => {
    const t = e.target;
    if (!t || !['INPUT', 'TEXTAREA'].includes(t.tagName)) return;
    if (['adminPass','adminPin','setupKey','setupPass','setupPass2','setupPin','setupPin2','recNewPass','recNewPin','recoveryCodeInp'].includes(t.id)) return;
