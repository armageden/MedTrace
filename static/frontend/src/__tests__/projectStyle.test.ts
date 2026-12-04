import { afterEach, describe, expect, it, vi } from 'vitest';
import { detectJiraProjectStyle, NEXT_GEN_VALIDATOR_NOTICE } from '../projectStyle';

// The real @forge/bridge requestJira constructs an internal `new Request('', ...)` that throws
// in non-Forge test environments, so mock the app bridge layer and assert the detect helper's
// contract (path, Accept header, fail-safe null returns) against a Response-shaped stub.
const requestJiraMock = vi.fn();

type ForgeBridgeModule = typeof import('../bridge');
type LoadedBridge = Awaited<ReturnType<ForgeBridgeModule['loadForgeBridge']>>;

vi.mock('../bridge', () => ({
  loadForgeBridge: vi.fn(async () => ({ requestJira: requestJiraMock }) as unknown as LoadedBridge),
}));

function makeResponse(status: number, body: unknown) {
  return {
    ok: status >= 200 && status < 300,
    status,
    json: async () => body,
  };
}

describe('FE: Team-managed (next-gen) project detection is non-blocking and fail-safe', () => {
  afterEach(() => {
    requestJiraMock.mockReset();
    vi.resetModules();
  });

  it('returns null without any Forge bridge (outside Forge), so no warning renders', async () => {
    const { loadForgeBridge } = await import('../bridge');
    vi.mocked(loadForgeBridge).mockRejectedValue(new Error('BridgeUnavailableError'));

    await expect(detectJiraProjectStyle('SCRUM')).resolves.toBeNull();
    expect(requestJiraMock).not.toHaveBeenCalled();
    vi.mocked(loadForgeBridge).mockImplementation(async () => ({ requestJira: requestJiraMock }) as unknown as LoadedBridge);
  });

  it('returns null when projectKey is missing or blank without touching the bridge', async () => {
    await expect(detectJiraProjectStyle(undefined)).resolves.toBeNull();
    await expect(detectJiraProjectStyle('   ')).resolves.toBeNull();
    expect(requestJiraMock).not.toHaveBeenCalled();
  });

  it('detects next-gen (Team-managed) projects through requestJira with the read:jira-work REST shape', async () => {
    requestJiraMock.mockResolvedValue(makeResponse(200, { key: 'SCRUM', style: 'next-gen' }));

    await expect(detectJiraProjectStyle('scrum')).resolves.toBe('next-gen');
    expect(requestJiraMock).toHaveBeenCalledTimes(1);
    const [path, init] = requestJiraMock.mock.calls[0];
    expect(path).toBe('/rest/api/3/project/SCRUM');
    expect(init.headers.Accept).toBe('application/json');
  });

  it('detects classic (Company-managed) projects so the warning stays hidden', async () => {
    requestJiraMock.mockResolvedValue(makeResponse(200, { key: 'MED', style: 'classic' }));

    await expect(detectJiraProjectStyle('MED')).resolves.toBe('classic');
  });

  it('returns null on non-OK HTTP status and on unrecognized style values (fail-safe)', async () => {
    requestJiraMock.mockResolvedValue(makeResponse(403, {}));
    await expect(detectJiraProjectStyle('MED')).resolves.toBeNull();

    requestJiraMock.mockResolvedValue(makeResponse(200, { key: 'MED' }));
    await expect(detectJiraProjectStyle('MED')).resolves.toBeNull();
  });

  it('returns null when the bridge call throws (never breaks panel rendering)', async () => {
    requestJiraMock.mockRejectedValue(new Error('Bridge RPC failed'));
    await expect(detectJiraProjectStyle('MED')).resolves.toBeNull();
  });

  it('documents the exact Company-managed validator restriction in the notice copy', () => {
    expect(NEXT_GEN_VALIDATOR_NOTICE).toMatch(/Team-managed \(next-gen\)/);
    expect(NEXT_GEN_VALIDATOR_NOTICE).toMatch(/Company-managed/);
    expect(NEXT_GEN_VALIDATOR_NOTICE).toMatch(/MedTrace IEC 62304 Safety Gate/);
  });
});
