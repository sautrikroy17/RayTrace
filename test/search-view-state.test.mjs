import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

test('RT-BUG-016: SearchView keeps selected range and resets offset when clearing custom zoom', async () => {
  const {
    createSearchState,
    applySubmittedQuery,
    syncExternalQuery,
    selectTimeRange,
    zoomToBucket,
    clearCustomRange,
  } = await import('../dashboard/app/search-state.ts');

  // 1. Selecting 30d or zooming into a histogram bucket must survive query/facet/cluster submissions.
  let state = createSearchState('');
  state = selectTimeRange(state, '30d');
  state = applySubmittedQuery(state, 'outcome:failed');
  assert.equal(state.range, '30d');
  assert.equal(state.query, 'outcome:failed');
  assert.equal(state.offset, 0);

  // Histogram zoom + facet filter + external navigation preserves zoomed window.
  state = zoomToBucket({ ...state, offset: 100 }, 1_700_000_000_000, 86_400_000);
  assert.equal(state.range, 'custom');
  assert.deepEqual(state.custom, { from: 1_700_000_000_000, to: 1_700_086_399_999 });
  assert.equal(state.offset, 0);

  state = applySubmittedQuery(state, 'outcome:failed tool:Bash');
  assert.equal(state.range, 'custom');
  assert.deepEqual(state.custom, { from: 1_700_000_000_000, to: 1_700_086_399_999 });

  state = syncExternalQuery(state, 'exit:127');
  assert.equal(state.range, 'custom');
  assert.equal(state.query, 'exit:127');
  assert.equal(state.offset, 0);

  // 2. Clearing the custom window chip from page 2+ must reset offset to 0.
  state = { ...state, offset: 50 };
  state = clearCustomRange(state);
  assert.equal(state.range, '7d');
  assert.equal(state.custom, null);
  assert.equal(state.offset, 0);

  // 3. Dashboard must not remount SearchView via key={place.q}.
  const dashboardSource = readFileSync(new URL('../dashboard/app/dashboard.tsx', import.meta.url), 'utf8');
  assert.doesNotMatch(dashboardSource, /<SearchView\s+key=\{place\.q\}/);

  const searchViewSource = readFileSync(new URL('../dashboard/app/search-view.tsx', import.meta.url), 'utf8');
  assert.match(searchViewSource, /clearCustomRange/);
  assert.match(searchViewSource, /AbortController/);
});

test('withFilter replaces field aliases cleanly and formatBucketLabel formats sub-day spans with time', async () => {
  const { withFilter, formatBucketLabel } = await import('../dashboard/app/search-state.ts');

  assert.equal(withFilter('exit:127', 'exit_code', '1'), 'exit_code:1');
  assert.equal(withFilter('-http:>=400 model:gpt-4o', 'http_status', '200'), 'model:gpt-4o http_status:200');
  assert.equal(withFilter('status:failed', 'outcome', 'ok'), 'outcome:ok');
  assert.equal(withFilter('failed tool:Bash', 'outcome', 'ok'), 'tool:Bash outcome:ok');
  assert.equal(withFilter('sig:abc123', 'signature', 'def456'), 'signature:def456');
  assert.equal(withFilter('status:failed | stats count by tool', 'outcome', 'ok'), 'outcome:ok | stats count by tool');

  const t1 = Date.UTC(2026, 11, 10, 10, 0, 0);
  const t2 = Date.UTC(2026, 11, 10, 11, 0, 0);
  assert.notEqual(formatBucketLabel(t1, 3_600_000), formatBucketLabel(t2, 3_600_000));
  assert.equal(formatBucketLabel(t1, 86_400_000), formatBucketLabel(t2, 86_400_000));
});
