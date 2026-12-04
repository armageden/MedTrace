export type JiraProjectStyle = 'next-gen' | 'classic';

/**
 * Inline notice copy for Team-managed (`next-gen`) Jira projects, where Atlassian
 * restricts Forge workflow validators like the MedTrace IEC 62304 Safety Gate.
 */
export const NEXT_GEN_VALIDATOR_NOTICE =
  'This is a Team-managed (next-gen) Jira project. Atlassian restricts Forge workflow ' +
  'validators (MedTrace IEC 62304 Safety Gate) to Company-managed Jira projects — create a ' +
  'Company-managed project to bind the live Done gate. Test Human Gate and the CI release ' +
  'gate still work here.';

/**
 * Detects whether a Jira project is Team-managed (`next-gen`) or Company-managed (`classic`)
 * using the project REST resource covered by the existing `read:jira-work` scope.
 *
 * Non-blocking and fail-safe by design: returns `null` (no warning) outside Forge, without a
 * project key, on any non-OK HTTP status, on an unrecognized style value, or on any bridge
 * error, so a detection failure can never break panel rendering.
 */
export async function detectJiraProjectStyle(
  projectKey: string | undefined
): Promise<JiraProjectStyle | null> {
  const trimmed = (projectKey || '').trim();
  if (!trimmed) {
    return null;
  }
  try {
    const { loadForgeBridge } = await import('./bridge');
    const bridge = await loadForgeBridge();
    const response = await bridge.requestJira(
      `/rest/api/3/project/${encodeURIComponent(trimmed.toUpperCase())}`,
      { headers: { Accept: 'application/json' } }
    );
    if (!response.ok) {
      return null;
    }
    const body = (await response.json()) as { style?: unknown };
    return body.style === 'next-gen' || body.style === 'classic' ? body.style : null;
  } catch {
    return null;
  }
}
