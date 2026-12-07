import { describe, expect, it } from 'vitest';
import { isSubsidiary, modeLabel, modesFor, offeredModes, ownerAgent } from './modes';

describe('mode picker', () => {
  it('offers only Administrative and Render a view in a subsidiary, even when the backend allows more', () => {
    const allowed = ['control_plane', 'accountability', 'notebook_lm', 'ui_render'];
    expect(isSubsidiary(allowed)).toBe(true);
    expect(offeredModes(allowed, true).map((m) => modeLabel(m, true))).toEqual(['Administrative', 'Render a view']);
  });
  it('offers the owner Personal, Accountability, Notebook, Render a view and Developer, with no Control plane', () => {
    const allowed = ['personal', 'control_plane', 'accountability', 'notebook_lm', 'ui_render'];
    expect(isSubsidiary(allowed)).toBe(false);
    expect(offeredModes(allowed, false).map((m) => modeLabel(m, false))).toEqual([
      'Personal',
      'Accountability',
      'Notebook',
      'Render a view',
      'Developer'
    ]);
    expect(modesFor(false)).not.toContain('project');
  });
  it('binds Developer to the control-plane chatbot agent', () => {
    expect(ownerAgent('control_plane')).toBe('control_plane');
    expect(ownerAgent('accountability')).toBe('accountability');
    expect(ownerAgent('personal')).toBe('dashboard');
  });
});
