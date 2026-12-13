import { describe, expect, it, vi } from 'vitest';
import { Session, isRetryable } from './session';
import type { Door, Receipt } from '../door/types';
import type { Frame } from '../state/reducer';

function fakeDoor() {
  const calls: string[] = [];
  const door: Door = {
    async callMethod(plugin, method): Promise<Receipt> {
      calls.push(`${plugin}.${method}`);
      if (method === 'list_components') return { result: { components: [{ name: 'Text', props_schema: {} }] } };
      return { outcome: 'completed' };
    }
  };
  return { door, calls };
}

const frame = (plugin: string, gen: bigint, catalog = 'c1'): Frame => ({
  plugin_id: plugin, object_path: `/p/${plugin}`, kind: 'update', value: { n: Number(gen) }, catalog_hash: catalog, state_generation: gen
});

describe('session', () => {
  it('loads sealed components without fuse.get_catalog, then applies the feed', async () => {
    const { door, calls } = fakeDoor();
    const s = new Session(door, async function* () {
      yield frame('incus', 1n);
      yield frame('incus', 2n);
    });
    const ac = new AbortController();
    const done = s.run(ac.signal);
    await new Promise((r) => setTimeout(r, 10));
    ac.abort();
    await done;
    expect(calls).not.toContain('fuse.get_catalog');
    expect(s.catalogHash).toBe('c1');
    expect(s.components.map((c) => c.name)).toEqual(['Text']);
    expect(s.feeds.plugins.get('incus')?.paths.get('/p/incus')?.generation).toBe(2n);
  });

  it('reloads components and hydrates again when a frame reports a new catalog hash', async () => {
    const { door, calls } = fakeDoor();
    let runs = 0;
    const s = new Session(door, async function* () {
      if (++runs > 1) return; // second hydration: the server ends the stream cleanly
      yield frame('incus', 1n, 'c1');
      yield frame('incus', 2n, 'c2');
    });
    await s.run();
    expect(runs).toBe(2);
    expect(calls.filter((c) => c === 'json_render.list_components').length).toBe(2);
    expect(s.status).toBe('stopped');
  });

  it('retries only transport unavailability or an expired proof', () => {
    expect(isRetryable({ code: 'UNAVAILABLE' })).toBe(true);
    expect(isRetryable({ code: 'PERMISSION_DENIED' })).toBe(false);
    expect(isRetryable(new Error('proof expired'))).toBe(true);
  });

});

describe('picker through the mount', () => {
  const offered = {
    providers: [
      { ref: 'opencode.go_personal', label: 'go_personal', models: ['glm-5.3-flash'] },
      { ref: 'anthropic.claude', label: 'claude', models: [] },
      { ref: 'openai.default', label: 'default', models: ['gpt-5'] }
    ]
  };
  function mountDoor() {
    const calls: Array<[string, unknown]> = [];
    const door: Door = {
      async callMethod(plugin, method, args): Promise<Receipt> {
        calls.push([`${plugin}.${method}`, args]);
        if (method === 'get_context') return { success: true, result: { mode: 'ui_render', project_id: null, allowed_modes: ['control_plane', 'ui_render'] } };
        if (method === 'PickerOptions') return { success: true, result: offered };
        if (method === 'PickerSelection') return { success: true, result: { mode: 'ui_render', provider: 'opencode.go_personal', model: 'glm-5.3-flash' } };
        if (method === 'PickerSelect') return { success: true, result: { mode: 'ui_render', provider: 'openai.default', model: 'gpt-5' } };
        return { success: true, outcome: 'completed', result: { mode: 'control_plane' } };
      }
    };
    return { door, calls };
  }
  it('reads modes and the current project from the project plugin', async () => {
    const { door, calls } = mountDoor();
    const s = new Session(door, async function* () {});
    expect(await s.readContext()).toEqual({ allowed: ['control_plane', 'ui_render'], mode: 'ui_render', project_id: undefined });
    expect(calls.map(([c]) => c)).toEqual(['project.get_context']);
  });
  it('lists authenticated profiles that name a model and reads the binding for the mode', async () => {
    const { door, calls } = mountDoor();
    const s = new Session(door, async function* () {});
    expect(await s.pickerProfiles()).toEqual([
      { reference: 'opencode.go_personal', label: 'go_personal', models: ['glm-5.3-flash'] },
      { reference: 'openai.default', label: 'default', models: ['gpt-5'] }
    ]);
    expect(await s.pickerSelection('ui_render')).toEqual({ provider: 'opencode.go_personal', model: 'glm-5.3-flash' });
    expect(calls).toEqual([
      ['threetched.PickerOptions', {}],
      ['threetched.PickerSelection', { mode: 'ui_render' }]
    ]);
  });
  it('binds the mode through one sealed select, through the mount and not /exchange/v1', async () => {
    const { door, calls } = mountDoor();
    const fetchSpy = vi.spyOn(globalThis, 'fetch');
    try {
      const s = new Session(door, async function* () {});
      await s.selectContext('ui_render');
      await s.pickerSelect('ui_render', 'openai.default', 'gpt-5');
      expect(s.model).toBe('gpt-5');
      expect(calls).toEqual([
        ['project.select_context', { mode: 'ui_render' }],
        ['threetched.PickerSelect', { mode: 'ui_render', provider: 'openai.default', model: 'gpt-5' }]
      ]);
      expect(fetchSpy).not.toHaveBeenCalled();
    } finally {
      fetchSpy.mockRestore();
    }
  });
  it('fails with the sealed method\'s own error', async () => {
    const door: Door = { async callMethod() { return { success: false, outcome: 'denied', result: { error: 'provider is not an offered profile for this identity' } }; } };
    await expect(new Session(door, async function* () {}).pickerSelect('ui_render', 'missing.profile', 'none')).rejects.toThrow('provider is not an offered profile');
  });
});
