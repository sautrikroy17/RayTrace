export const RANGES = [
  { id: '24h', label: 'Last 24h', ms: 86_400_000 },
  { id: '7d', label: 'Last 7d', ms: 7 * 86_400_000 },
  { id: '30d', label: 'Last 30d', ms: 30 * 86_400_000 },
  { id: 'all', label: 'All time', ms: null },
] as const;

export type RangeId = typeof RANGES[number]['id'] | 'custom';
export type CustomWindow = { from: number; to: number };

export type SearchState = {
  input: string;
  query: string;
  range: RangeId;
  custom: CustomWindow | null;
  offset: number;
};

/** Initial state for SearchView: defaults to the 7d window and offset 0. */
export function createSearchState(initialQuery = ''): SearchState {
  return {
    input: initialQuery,
    query: initialQuery,
    range: '7d',
    custom: null,
    offset: 0,
  };
}

/** Updates query and input after a submit/facet/cluster click while keeping the active time window. */
export function applySubmittedQuery(state: SearchState, next: string): SearchState {
  return { ...state, input: next, query: next, offset: 0 };
}

/** Syncs externally changed URL/sidebar queries while preserving the user's active time window. */
export function syncExternalQuery(state: SearchState, nextInitialQuery: string): SearchState {
  return { ...state, input: nextInitialQuery, query: nextInitialQuery, offset: 0 };
}

/** Changes the preset time window and resets pagination to the first page. */
export function selectTimeRange(state: SearchState, range: RangeId): SearchState {
  return { ...state, range, custom: null, offset: 0 };
}

/** Zooms into a histogram bucket and resets pagination to the first page. */
export function zoomToBucket(state: SearchState, from: number, bucketMs: number): SearchState {
  return { ...state, range: 'custom', custom: { from, to: from + bucketMs - 1 }, offset: 0 };
}

/** Clears the custom histogram zoom back to the default 7d window and resets pagination. */
export function clearCustomRange(state: SearchState): SearchState {
  return { ...state, range: '7d', custom: null, offset: 0 };
}

const FILTER_ALIASES: Record<string, string[]> = {
  outcome: ['outcome', 'status'],
  exit_code: ['exit_code', 'exit'],
  http_status: ['http_status', 'http'],
  signature: ['signature', 'sig'],
  tool: ['tool', 'tool_name'],
};

/** Splits a query at the first unquoted `|` pipe into `[filterHead, pipeSuffix]`. */
function splitPipe(query: string): [string, string] {
  let quote: string | null = null;
  for (let i = 0; i < query.length; i++) {
    const ch = query[i];
    if (ch === '\\' && quote) { i++; continue; }
    if (ch === '"' || ch === "'") quote = quote === ch ? null : (quote ?? ch);
    else if (ch === '|' && !quote) return [query.slice(0, i), query.slice(i)];
  }
  return [query, ''];
}

/** Replace (or append) one `field:value` filter in the filter prefix of the
 * query, stripping known field aliases and bare `failed`/`failure` tokens. */
export function withFilter(query: string, field: string, value: string): string {
  const [head, pipe] = splitPipe(query);
  const names = FILTER_ALIASES[field] ?? [field];
  const fieldPattern = new RegExp(`(^|\\s)-?(?:${names.join('|')}):(?:"[^"]*"|\\S+)`, 'gi');
  let cleaned = head.replace(fieldPattern, ' ');
  if (field === 'outcome') {
    cleaned = cleaned.replace(/(^|\s)(?:failed|failure)(?=\s|$)/gi, ' ');
  }
  cleaned = cleaned.replace(/\s+/g, ' ').trim();
  const formatted = /[\s|]/.test(value) ? `"${value.replace(/"/g, '')}"` : value;
  const nextHead = `${cleaned} ${field}:${formatted}`.trim();
  return pipe ? `${nextHead} ${pipe.trim()}` : nextHead;
}

/** Formats time-bucket axis/tooltip labels, adding time-of-day for sub-day spans. */
export function formatBucketLabel(t: number, spanMs?: number | null): string {
  const date = new Date(t);
  if (spanMs != null && spanMs > 0 && spanMs < 86_400_000) {
    return date.toLocaleString(undefined, { day: 'numeric', month: 'short', hour: 'numeric', minute: '2-digit' });
  }
  return date.toLocaleDateString(undefined, { day: 'numeric', month: 'short' });
}
