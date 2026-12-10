/**
 * OpenShell sandboxes: review and answer what sandboxed agents ask for, without leaving the chat.
 *
 *  - A right-side "Sandbox" pane that follows the focused chat. It shows that chat's sandbox: its
 *    pending requests (network rules from the agent or drafted from denied connections, packages,
 *    scripts to keep as tools), recent decisions (revocable), recent denials, and the sandbox's
 *    autopilot mode (Off / Advise / Auto). Every request is answered in place.
 *  - Native notifications for requests that no chat card covers (OpenShell's own drafts, requests
 *    whose card closed), with Allow / Deny buttons (signed macOS builds) and a body click that opens
 *    the chat. In the app, a toast with a Review button instead.
 *  - A status-bar chip with the pending count, and a full page (/openshell-sandboxes) with every
 *    sandbox of the profile, its policy, logs, the reviewed tool library and the image backlog.
 *
 * Backend: the plugin's dashboard/plugin_api.py, mounted at /api/plugins/openshell-sandboxes (the
 * folder name and the plugin id must stay `openshell-sandboxes` for ctx.rest to reach it).
 */
import {
  Badge,
  Button,
  Codicon,
  EmptyState,
  host,
  Input,
  PALETTE_AREA,
  PANES_AREA,
  ROUTES_AREA,
  ScrollArea,
  SegmentedControl,
  SIDEBAR_NAV_AREA,
  Skeleton,
  STATUSBAR_AREAS,
  StatusDot,
  Tabs,
  TabsList,
  TabsTrigger,
  Tip,
  useQuery,
  useQueryClient,
  useValue
} from '@hermes/plugin-sdk'
import { createElement as h, Fragment, useEffect, useState } from 'react'

const PLUGIN_ID = 'openshell-sandboxes'
const ROUTE = '/openshell-sandboxes'
const SESSION_POLL_MS = 5000
const ATTENTION_POLL_MS = 8000
const PAGE_POLL_MS = 8000
const REQUEST_TIMEOUT_MS = 30_000
// Approving a package proposes + approves registry rules and waits for the reload.
const DECIDE_TIMEOUT_MS = 120_000
// Under autopilot, give the model this long before notifying about a request it has not judged.
const AUTOPILOT_GRACE_MS = 30_000
const MAX_NOTIFY_SEEN = 400

let rest = null
let os = null

const LIVE = { refetchOnWindowFocus: 'always', retry: false }

// ── transport ───────────────────────────────────────────────────────────────────────────

const get = path => rest(path, { timeoutMs: REQUEST_TIMEOUT_MS })
const post = (path, body, timeoutMs = DECIDE_TIMEOUT_MS) =>
  rest(path, { method: 'POST', body: body || {}, timeoutMs })

/** The backend's own words for a failed call: the JSON `detail` after the transport's prefix. */
function errText(err) {
  const raw = String((err && err.message) || err || 'request failed')
  const brace = raw.indexOf('{')
  if (brace >= 0) {
    try {
      const parsed = JSON.parse(raw.slice(brace))
      if (parsed && parsed.detail) return String(parsed.detail)
    } catch {
      // not JSON
    }
  }
  return raw.replace(/^\d{3}:\s*/, '')
}

const enc = encodeURIComponent

const api = {
  session: id => get(`/sessions/${enc(id)}`),
  attention: () => get('/attention'),
  sandboxes: () => get('/sandboxes'),
  requests: name => get(`/sandboxes/${enc(name)}/requests`),
  denials: name => get(`/sandboxes/${enc(name)}/denials`),
  policy: name => get(`/sandboxes/${enc(name)}/policy`),
  logs: name => get(`/sandboxes/${enc(name)}/logs?lines=200`),
  tools: () => get('/tools'),
  toolRequest: id => get(`/tool-requests/${enc(id)}`),
  setMode: (name, mode) => post(`/sandboxes/${enc(name)}/autopilot`, { mode }, REQUEST_TIMEOUT_MS),
  judge: (name, id) => post(`/sandboxes/${enc(name)}/judge/${enc(id)}`, {}, DECIDE_TIMEOUT_MS),
  revokeTool: name => post(`/tools/${enc(name)}/revoke`, {}, REQUEST_TIMEOUT_MS),
  revokeGrant: (id, reason) => post(`/tool-requests/${enc(id)}/revoke`, { reason: reason || '' }, REQUEST_TIMEOUT_MS),
  decide(req, action, reason) {
    if (req.kind === 'network') {
      return post(`/sandboxes/${enc(req.sandbox)}/rules/${enc(req.id)}/${action}`,
        action === 'reject' ? { reason: reason || '' } : {})
    }
    return post(`/tool-requests/${enc(req.id)}/${action}`, action === 'reject' ? { reason: reason || '' } : {})
  }
}

function invalidate(queryClient) {
  queryClient.invalidateQueries({ queryKey: [PLUGIN_ID] })
}

// ── small pieces ────────────────────────────────────────────────────────────────────────

const KIND_ICON = { network: 'globe', package: 'package', script: 'file-code', tool_access: 'tools' }

const muted = { color: 'var(--ui-text-tertiary, var(--ui-text-secondary))' }
const small = { fontSize: '0.6875rem', lineHeight: '1rem' }
const mono = { fontFamily: 'var(--font-mono, ui-monospace, monospace)', fontSize: '0.6875rem' }

function ago(ts) {
  if (!ts) return ''
  const secs = Math.max(0, Math.round(Date.now() / 1000 - Number(ts)))
  if (secs < 60) return `${secs}s ago`
  if (secs < 3600) return `${Math.round(secs / 60)}m ago`
  if (secs < 86400) return `${Math.round(secs / 3600)}h ago`
  return `${Math.round(secs / 86400)}d ago`
}

function StatusBadge({ status }) {
  const variant =
    status === 'approved' ? 'success' : status === 'rejected' ? 'destructive' : status === 'revoked' ? 'muted' : 'warn'
  return h(Badge, { size: 'xs', variant }, status || 'unknown')
}

function VerdictLine({ verdict }) {
  if (!verdict || !verdict.decision) {
    return verdict && verdict.claimed_at
      ? h('div', { style: { ...small, ...muted } }, 'Autopilot is judging…')
      : null
  }
  const variant = verdict.decision === 'approve' ? 'success' : verdict.decision === 'reject' ? 'destructive' : 'muted'
  const label = verdict.applied ? `autopilot ${verdict.decision}d` : `autopilot: ${verdict.decision}`
  return h(
    'div',
    { style: { display: 'flex', gap: '0.375rem', alignItems: 'baseline', ...small } },
    h(Badge, { size: 'xs', variant }, label),
    h('span', { style: muted }, verdict.reason || '')
  )
}

function Section({ title, count, children, defaultOpen = true, right }) {
  const [open, setOpen] = useState(defaultOpen)
  return h(
    'section',
    { style: { display: 'flex', flexDirection: 'column', gap: '0.375rem' } },
    h(
      'div',
      { style: { display: 'flex', alignItems: 'center', gap: '0.375rem' } },
      h(
        'button',
        {
          type: 'button',
          onClick: () => setOpen(!open),
          style: {
            all: 'unset', cursor: 'pointer', display: 'flex', alignItems: 'center', gap: '0.25rem',
            fontSize: '0.6875rem', fontWeight: 600, textTransform: 'uppercase', letterSpacing: '0.04em',
            color: 'var(--ui-text-secondary)'
          }
        },
        h(Codicon, { name: open ? 'chevron-down' : 'chevron-right', size: '0.75rem' }),
        title,
        count != null ? h(Badge, { size: 'xs', variant: count ? 'warn' : 'muted' }, String(count)) : null
      ),
      h('div', { style: { flex: 1 } }),
      right || null
    ),
    open ? children : null
  )
}

// ── one request ─────────────────────────────────────────────────────────────────────────

function requestDetail(req) {
  if (req.kind === 'network') {
    const bits = []
    if (req.binaries && req.binaries.length) bits.push(req.binaries.join(', '))
    bits.push(req.source === 'draft' ? 'drafted from a denied connection' : 'requested by the agent')
    if (req.hits_count) bits.push(`${req.hits_count} hits`)
    if (req.prover) bits.push(`prover: ${req.prover}`)
    return bits.join(' · ')
  }
  if (req.kind === 'package') {
    return [req.intent, req.hosts && req.hosts.length ? `registry: ${req.hosts.join(', ')}` : 'image backlog only']
      .filter(Boolean)
      .join(' · ')
  }
  if (req.kind === 'tool_access') {
    const toolList = req.tools && req.tools.length ? `tools: ${req.tools.join(', ')}` : ''
    return [req.intent, toolList, 'this sandbox only'].filter(Boolean).join(' · ')
  }
  return [req.description, req.usage ? `usage: ${req.usage}` : '', req.source_path]
    .filter(Boolean)
    .join(' · ')
}

function ScriptBody({ req }) {
  const q = useQuery({
    queryKey: [PLUGIN_ID, 'tool-request', req.id],
    queryFn: () => api.toolRequest(req.id),
    enabled: !req.content,
    retry: false
  })
  const content = req.content || (q.data && q.data.content)
  if (!content) return q.isLoading ? h(Skeleton, { style: { height: '3rem' } }) : null
  return h(
    'pre',
    {
      style: {
        ...mono, margin: 0, padding: '0.5rem', maxHeight: '18rem', overflow: 'auto', whiteSpace: 'pre',
        border: '1px solid var(--ui-stroke-secondary)', borderRadius: '4px'
      }
    },
    content
  )
}

function RequestCard({ req }) {
  const queryClient = useQueryClient()
  const [busy, setBusy] = useState('')
  const [error, setError] = useState('')
  const [rejecting, setRejecting] = useState(false)
  const [reason, setReason] = useState('')
  const [showCode, setShowCode] = useState(false)
  const pending = req.status === 'pending'

  async function run(label, fn) {
    setBusy(label)
    setError('')
    try {
      await fn()
      invalidate(queryClient)
    } catch (err) {
      setError(errText(err))
    } finally {
      setBusy('')
    }
  }

  const approve = () => run('approve', () => api.decide(req, 'approve'))
  const reject = () =>
    run('reject', async () => {
      if (req.kind === 'tool_access' && req.status === 'approved') {
        await api.revokeGrant(req.id, reason.trim() || 'Revoked from the sandbox sidebar.')
      } else {
        await api.decide(req, 'reject', reason.trim() || 'Rejected from the sandbox sidebar.')
      }
      setRejecting(false)
      setReason('')
    })
  const judge = () => run('judge', () => api.judge(req.sandbox, req.id))

  const actions = []
  if (pending) {
    actions.push(
      h(Button, { key: 'a', size: 'xs', disabled: Boolean(busy), onClick: approve }, busy === 'approve' ? 'Allowing…' : 'Allow'),
      h(Button, { key: 'r', size: 'xs', variant: 'outline', disabled: Boolean(busy), onClick: () => setRejecting(!rejecting) }, 'Deny'),
      h(
        Tip,
        { key: 'j', label: 'Ask the decision model now (advice only unless this sandbox is on Auto)' },
        h(Button, { size: 'xs', variant: 'ghost', disabled: Boolean(busy), onClick: judge },
          h(Codicon, { name: 'sparkle', size: '0.75rem' }), busy === 'judge' ? 'Judging…' : 'Ask autopilot')
      )
    )
  } else if ((req.kind === 'network' || req.kind === 'tool_access') && req.status === 'approved') {
    actions.push(h(Button, { key: 'rv', size: 'xs', variant: 'ghost', disabled: Boolean(busy), onClick: () => setRejecting(!rejecting) }, 'Revoke'))
  } else if (req.kind === 'network' && req.status === 'rejected') {
    actions.push(h(Button, { key: 'ra', size: 'xs', variant: 'ghost', disabled: Boolean(busy), onClick: approve }, 'Allow anyway'))
  }
  if (req.kind === 'script') {
    actions.push(h(Button, { key: 'c', size: 'xs', variant: 'ghost', onClick: () => setShowCode(!showCode) }, showCode ? 'Hide code' : 'View code'))
  }

  return h(
    'div',
    {
      style: {
        display: 'flex', flexDirection: 'column', gap: '0.3rem', padding: '0.5rem 0.625rem',
        border: '1px solid var(--ui-stroke-secondary)', borderRadius: '6px'
      }
    },
    h(
      'div',
      { style: { display: 'flex', alignItems: 'flex-start', gap: '0.375rem' } },
      h(Codicon, { name: KIND_ICON[req.kind] || 'question', size: '0.875rem' }),
      h('div', { style: { flex: 1, minWidth: 0, fontSize: '0.75rem', fontWeight: 500, wordBreak: 'break-word' } }, req.summary || req.id),
      req.in_chat && pending ? h(Badge, { size: 'xs', variant: 'outline' }, 'card in chat') : null,
      h(StatusBadge, { status: req.status })
    ),
    h('div', { style: { ...small, ...muted, wordBreak: 'break-word' } }, requestDetail(req)),
    req.kind === 'network' && req.rationale && req.source !== 'draft'
      ? h('div', { style: { ...small, wordBreak: 'break-word' } }, `“${req.rationale}”`)
      : null,
    !pending && req.reason ? h('div', { style: { ...small, ...muted } }, `${req.decided_by || 'decided'}: ${req.reason}`) : null,
    req.status === 'revoked' && req.revoke_reason
      ? h('div', { style: { ...small, ...muted } }, `revoked (${req.revoked_by || 'operator'}): ${req.revoke_reason}`)
      : null,
    h(VerdictLine, { verdict: req.verdict }),
    showCode ? h(ScriptBody, { req }) : null,
    rejecting
      ? h(
          'form',
          {
            style: { display: 'flex', gap: '0.375rem' },
            onSubmit: e => {
              e.preventDefault()
              reject()
            }
          },
          h(Input, {
            autoFocus: true,
            value: reason,
            placeholder: 'Reason for the agent (optional)',
            onChange: e => setReason(e.target.value),
            style: { height: '1.5rem', fontSize: '0.6875rem' }
          }),
          h(Button, { size: 'xs', variant: 'destructive', type: 'submit', disabled: Boolean(busy) },
            busy === 'reject' ? '…' : req.status === 'approved' ? 'Revoke' : 'Deny')
        )
      : null,
    actions.length ? h('div', { style: { display: 'flex', gap: '0.25rem', flexWrap: 'wrap' } }, actions) : null,
    error ? h('div', { style: { ...small, color: 'var(--ui-text-danger, #d33)' } }, error) : null
  )
}

// ── a sandbox's requests (shared by the pane and the page) ──────────────────────────────

const MODE_OPTIONS = [
  { id: 'off', label: 'Off' },
  { id: 'advise', label: 'Advise' },
  { id: 'auto', label: 'Auto' }
]

const MODE_HELP = {
  off: 'You decide every request.',
  advise: 'The decision model judges each request; you still decide.',
  auto: 'The decision model allows narrow read-only rules, packages and small scripts it is sure of, and denies risky ones. The rest waits for you. Only this sandbox changes.'
}

function AutopilotControl({ name, mode }) {
  const queryClient = useQueryClient()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  async function change(next) {
    if (next === mode) return
    setBusy(true)
    setError('')
    try {
      await api.setMode(name, next)
      invalidate(queryClient)
    } catch (err) {
      setError(errText(err))
    } finally {
      setBusy(false)
    }
  }
  return h(
    'div',
    { style: { display: 'flex', flexDirection: 'column', gap: '0.25rem' } },
    h(
      'div',
      { style: { display: 'flex', alignItems: 'center', gap: '0.5rem' } },
      h('span', { style: { ...small, fontWeight: 600 } }, 'Autopilot'),
      h(SegmentedControl, { options: MODE_OPTIONS, value: mode || 'off', onChange: change, disabled: busy })
    ),
    h('div', { style: { ...small, ...muted } }, MODE_HELP[mode || 'off']),
    error ? h('div', { style: { ...small, color: 'var(--ui-text-danger, #d33)' } }, error) : null
  )
}

function Denials({ name }) {
  const q = useQuery({
    queryKey: [PLUGIN_ID, 'denials', name],
    queryFn: () => api.denials(name),
    refetchInterval: 15_000,
    ...LIVE
  })
  const rows = (q.data && q.data.denials) || []
  if (q.isLoading) return h(Skeleton, { style: { height: '2rem' } })
  if (!rows.length) return h('div', { style: { ...small, ...muted } }, 'No denied connections in the last 30 minutes.')
  return h(
    'div',
    { style: { display: 'flex', flexDirection: 'column', gap: '0.125rem' } },
    rows.slice(0, 15).map((line, i) => h('div', { key: i, style: { ...mono, ...muted, wordBreak: 'break-all' } }, line))
  )
}

function RequestsView({ name, data }) {
  const network = (data && data.network) || []
  const tools = (data && data.tools) || []
  const all = [...network, ...tools]
  const pending = all.filter(r => r.status === 'pending')
  const decided = all
    .filter(r => r.status !== 'pending')
    .sort((a, b) => Number(b.decided_at || b.created_at || 0) - Number(a.decided_at || a.created_at || 0))
  return h(
    Fragment,
    null,
    h(AutopilotControl, { name, mode: data && data.autopilot }),
    h(
      Section,
      { title: 'Pending', count: pending.length },
      pending.length
        ? pending.map(req => h(RequestCard, { key: `${req.kind}:${req.id}`, req }))
        : h('div', { style: { ...small, ...muted } }, 'Nothing is waiting.')
    ),
    h(
      Section,
      { title: 'Decided', count: null, defaultOpen: false },
      decided.length
        ? decided.slice(0, 30).map(req => h(RequestCard, { key: `${req.kind}:${req.id}`, req }))
        : h('div', { style: { ...small, ...muted } }, 'No decisions yet.')
    ),
    h(Section, { title: 'Recent denials', count: null, defaultOpen: false }, h(Denials, { name }))
  )
}

// ── the right-side pane ─────────────────────────────────────────────────────────────────

function SandboxPane() {
  const sessionId = useValue(host.state.focusedStoredSessionId)
  const q = useQuery({
    queryKey: [PLUGIN_ID, 'session', sessionId],
    queryFn: () => api.session(sessionId),
    enabled: Boolean(sessionId),
    refetchInterval: SESSION_POLL_MS,
    ...LIVE
  })
  const attention = useAttention()
  const elsewhere = ((attention.data && attention.data.items) || []).filter(i => i.session_id !== sessionId)

  let body
  if (!sessionId) {
    body = h(EmptyState, { title: 'No chat focused', description: 'Open a chat that runs in an OpenShell sandbox.' })
  } else if (q.isLoading) {
    body = h(Skeleton, { style: { height: '6rem' } })
  } else if (q.error) {
    body = h(EmptyState, { title: 'Sandbox status unavailable', description: errText(q.error) })
  } else if (!q.data || !q.data.sandbox) {
    body = h(EmptyState, {
      title: 'No sandbox for this chat',
      description: `This chat has not run a command in an OpenShell sandbox of profile ${(q.data && q.data.owner) || ''} yet.`
    })
  } else {
    const sb = q.data.sandbox
    body = h(
      Fragment,
      null,
      h(
        'div',
        { style: { display: 'flex', alignItems: 'center', gap: '0.375rem' } },
        h(StatusDot, { tone: sb.phase === 'Ready' ? 'good' : sb.phase === 'Stopped' ? 'muted' : 'warn' }),
        h('span', { style: { ...mono, fontWeight: 600 } }, sb.name),
        h('span', { style: { ...small, ...muted } }, `${sb.phase} · policy v${sb.policy_version ?? '?'}`)
      ),
      q.data.requests
        ? h(RequestsView, { name: sb.name, data: q.data.requests })
        : h('div', { style: { ...small, ...muted } }, `The sandbox is ${sb.phase}; requests show once it is Ready.`)
    )
  }

  return h(
    ScrollArea,
    { style: { height: '100%' } },
    h(
      'div',
      { style: { display: 'flex', flexDirection: 'column', gap: '0.75rem', padding: '0.75rem' } },
      body,
      elsewhere.length
        ? h(
            'button',
            {
              type: 'button',
              onClick: () => host.navigate(ROUTE),
              style: { all: 'unset', cursor: 'pointer', ...small, color: 'var(--ui-accent)' }
            },
            `${elsewhere.length} more pending in other sandboxes →`
          )
        : null
    )
  )
}

// ── attention: chip + notifications ─────────────────────────────────────────────────────

function useAttention() {
  return useQuery({
    queryKey: [PLUGIN_ID, 'attention'],
    queryFn: api.attention,
    refetchInterval: ATTENTION_POLL_MS,
    refetchIntervalInBackground: true,
    retry: false
  })
}

function StatusChip() {
  const q = useAttention()
  const items = (q.data && q.data.items) || []
  if (q.error || !items.length) return null
  return h(
    Tip,
    { label: `${items.length} sandbox request${items.length === 1 ? '' : 's'} waiting` },
    h(
      'button',
      {
        type: 'button',
        onClick: () => host.navigate(ROUTE),
        style: { all: 'unset', cursor: 'pointer', display: 'flex', alignItems: 'center', gap: '0.25rem', ...small }
      },
      h(Codicon, { name: 'shield', size: '0.75rem' }),
      h(Badge, { size: 'xs', variant: 'warn' }, String(items.length))
    )
  )
}

/** Whether an item deserves a notification of its own right now. */
function notifiable(item) {
  if (item.in_chat) return false // the chat card already notified, with Allow / Deny
  const verdict = item.verdict || {}
  if (item.autopilot === 'auto' && !verdict.decision) {
    const born = Number(item.created_at || 0) * 1000
    // Network chunks carry no creation time: wait one grace window from first sight instead.
    return born ? Date.now() - born > AUTOPILOT_GRACE_MS : 'defer'
  }
  return true
}

function itemTitle(item) {
  if (item.kind === 'network') return item.source === 'draft' ? 'Blocked connection' : 'Network request'
  if (item.kind === 'tool_access') return 'Tool access request'
  return item.kind === 'package' ? 'Package request' : 'Keep a script as a tool?'
}

function startNotifier(ctx, storage) {
  let seen = new Set(storage.get('seen', []) || [])
  const firstSeen = new Map()
  let primed = Boolean(storage.get('primed', false))

  const remember = id => {
    seen.add(id)
    if (seen.size > MAX_NOTIFY_SEEN) seen = new Set([...seen].slice(-MAX_NOTIFY_SEEN))
    storage.set('seen', [...seen])
  }

  function decideFrom(item, action) {
    const reason = action === 'reject' ? 'Denied from a notification.' : ''
    api.decide(item, action, reason).then(
      () => host.notify({ kind: 'success', message: `${action === 'approve' ? 'Allowed' : 'Denied'}: ${item.summary}` }),
      err => host.notify({ kind: 'error', message: `Could not ${action} ${item.summary}: ${errText(err)}` })
    )
  }

  async function tick() {
    let data
    try {
      data = await api.attention()
    } catch {
      return
    }
    const items = (data && data.items) || []
    if (!primed) {
      // First run on this machine: everything already waiting is old news.
      items.forEach(i => remember(`${i.kind}:${i.id}`))
      primed = true
      storage.set('primed', true)
      return
    }
    const fresh = []
    for (const item of items) {
      const key = `${item.kind}:${item.id}`
      if (seen.has(key)) continue
      if (!firstSeen.has(key)) firstSeen.set(key, Date.now())
      let ok = notifiable(item)
      if (ok === 'defer') ok = Date.now() - firstSeen.get(key) > AUTOPILOT_GRACE_MS
      if (!ok) continue
      remember(key)
      fresh.push(item)
    }
    if (!fresh.length) return
    const focused = typeof document !== 'undefined' && document.hasFocus()
    const open = item => (item.session_id ? `/${enc(item.session_id)}` : ROUTE)

    if (fresh.length > 2) {
      const title = `${fresh.length} sandbox requests waiting`
      const body = fresh.slice(0, 3).map(i => i.summary).join('\n')
      if (focused) host.notify({ kind: 'warning', title, message: body, action: { label: 'Review', onClick: () => host.navigate(ROUTE) } })
      else if (os) os.notify({ title, body, activate: ROUTE })
      return
    }
    for (const item of fresh) {
      const where = item.session_title ? ` · ${item.session_title}` : ` · ${item.sandbox}`
      const advice = item.verdict && item.verdict.decision ? `\nAutopilot: ${item.verdict.decision}: ${item.verdict.reason}` : ''
      if (focused) {
        host.notify({
          kind: 'warning',
          title: itemTitle(item),
          message: `${item.summary}${where}`,
          detail: advice.trim() || undefined,
          action: { label: 'Allow', onClick: () => decideFrom(item, 'approve') },
          secondaryAction: { label: 'Review', onClick: () => host.navigate(open(item)) },
          durationMs: 15_000
        })
      } else if (os) {
        os.notify({
          title: `${itemTitle(item)}${where}`,
          body: `${item.summary}${advice}`,
          activate: open(item),
          actions: [
            { id: 'allow', label: 'Allow', onAction: () => decideFrom(item, 'approve') },
            { id: 'deny', label: 'Deny', onAction: () => decideFrom(item, 'reject') }
          ]
        })
      }
    }
  }

  ctx.setInterval(() => void tick(), ATTENTION_POLL_MS)
  ctx.setTimeout(() => void tick(), 1500)
}

// ── the full page ───────────────────────────────────────────────────────────────────────

function SandboxList({ rows, selected, onSelect }) {
  return h(
    'div',
    { style: { display: 'flex', flexDirection: 'column', gap: '0.125rem' } },
    rows.map(row =>
      h(
        'button',
        {
          key: row.name,
          type: 'button',
          onClick: () => onSelect(row.name),
          style: {
            all: 'unset', cursor: 'pointer', display: 'flex', alignItems: 'center', gap: '0.375rem',
            padding: '0.375rem 0.5rem', borderRadius: '4px',
            background: row.name === selected ? 'var(--ui-bg-tertiary)' : 'transparent'
          }
        },
        h(StatusDot, { tone: row.phase === 'Ready' ? 'good' : row.phase === 'Stopped' ? 'muted' : 'warn' }),
        h('span', { style: { ...mono, flex: 1 } }, row.name),
        row.autopilot && row.autopilot !== 'off' ? h(Badge, { size: 'xs', variant: 'muted' }, row.autopilot) : null,
        (row.pending || 0) + (row.tool_pending || 0)
          ? h(Badge, { size: 'xs', variant: 'warn' }, String((row.pending || 0) + (row.tool_pending || 0)))
          : null
      )
    )
  )
}

function PolicyTab({ name }) {
  const q = useQuery({ queryKey: [PLUGIN_ID, 'policy', name], queryFn: () => api.policy(name), retry: false })
  if (q.isLoading) return h(Skeleton, { style: { height: '8rem' } })
  if (q.error) return h('div', { style: small }, errText(q.error))
  return h('pre', { style: { ...mono, margin: 0, whiteSpace: 'pre-wrap' } }, (q.data && q.data.yaml) || '(empty)')
}

function LogsTab({ name }) {
  const q = useQuery({ queryKey: [PLUGIN_ID, 'logs', name], queryFn: () => api.logs(name), refetchInterval: 10_000, ...LIVE })
  if (q.isLoading) return h(Skeleton, { style: { height: '8rem' } })
  if (q.error) return h('div', { style: small }, errText(q.error))
  const lines = (q.data && q.data.lines) || []
  return h(
    'div',
    { style: { display: 'flex', flexDirection: 'column' } },
    lines.slice(-200).map((l, i) =>
      h('div', { key: i, style: { ...mono, color: l.decision === 'DENIED' ? 'var(--ui-text-danger, #d33)' : undefined, wordBreak: 'break-all' } },
        `${l.level || ''} ${l.message}`)
    )
  )
}

function SandboxDetail({ name }) {
  const [tab, setTab] = useState('requests')
  const q = useQuery({
    queryKey: [PLUGIN_ID, 'requests', name],
    queryFn: () => api.requests(name),
    refetchInterval: PAGE_POLL_MS,
    enabled: tab === 'requests',
    ...LIVE
  })
  return h(
    'div',
    { style: { display: 'flex', flexDirection: 'column', gap: '0.75rem', minWidth: 0 } },
    h(
      Tabs,
      { value: tab, onValueChange: setTab },
      h(TabsList, null,
        h(TabsTrigger, { value: 'requests' }, 'Requests'),
        h(TabsTrigger, { value: 'policy' }, 'Policy'),
        h(TabsTrigger, { value: 'logs' }, 'Logs'))
    ),
    tab === 'requests'
      ? q.isLoading
        ? h(Skeleton, { style: { height: '6rem' } })
        : q.error
          ? h('div', { style: small }, errText(q.error))
          : h(RequestsView, { name, data: q.data })
      : tab === 'policy'
        ? h(PolicyTab, { name })
        : h(LogsTab, { name })
  )
}

function Library() {
  const queryClient = useQueryClient()
  const q = useQuery({ queryKey: [PLUGIN_ID, 'tools'], queryFn: api.tools, refetchInterval: 30_000, ...LIVE })
  const tools = (q.data && q.data.tools) || []
  const backlog = (q.data && q.data.backlog) || []
  return h(
    Fragment,
    null,
    h(
      Section,
      { title: 'Tool library', count: tools.length, defaultOpen: false },
      tools.length
        ? tools.map(t =>
            h('div', { key: t.name, style: { display: 'flex', gap: '0.5rem', alignItems: 'baseline', ...small } },
              h('span', { style: { ...mono, fontWeight: 600 } }, t.name),
              h('span', { style: { ...muted, flex: 1 } }, t.description),
              h(Button, {
                size: 'xs', variant: 'ghost',
                onClick: () => api.revokeTool(t.name).then(() => invalidate(queryClient), err => host.notify({ kind: 'error', message: errText(err) }))
              }, 'Remove'))
          )
        : h('div', { style: { ...small, ...muted } }, 'No reviewed scripts yet. Agents propose them with sandbox_request_tool.')
    ),
    h(
      Section,
      { title: 'Image backlog', count: backlog.length, defaultOpen: false },
      backlog.length
        ? backlog.map(p =>
            h('div', { key: `${p.manager}:${p.name}`, style: { ...small } },
              h('span', { style: { ...mono, fontWeight: 600 } }, `${p.manager}:${p.name}`),
              h('span', { style: muted }, ` · approved ${p.count}× · ${ago(p.last_requested)}`))
          )
        : h('div', { style: { ...small, ...muted } }, 'Packages approved at runtime land here, to bake into the next image.')
    )
  )
}

function FleetPage() {
  const [selected, setSelected] = useState('')
  const q = useQuery({ queryKey: [PLUGIN_ID, 'sandboxes'], queryFn: api.sandboxes, refetchInterval: PAGE_POLL_MS, ...LIVE })
  const rows = (q.data && q.data.sandboxes) || []
  useEffect(() => {
    if (!selected && rows.length) setSelected(rows[0].name)
  }, [rows.length, selected])
  return h(
    ScrollArea,
    { style: { height: '100%' } },
    h(
      'div',
      { style: { display: 'flex', flexDirection: 'column', gap: '1rem', padding: '1rem 1.25rem', maxWidth: '1100px' } },
      h('div', { style: { display: 'flex', alignItems: 'baseline', gap: '0.5rem' } },
        h('h1', { style: { margin: 0, fontSize: '1rem', fontWeight: 600 } }, 'OpenShell sandboxes'),
        h('span', { style: { ...small, ...muted } }, q.data ? `profile ${q.data.owner}` : '')),
      q.error ? h('div', { style: small }, errText(q.error)) : null,
      q.isLoading
        ? h(Skeleton, { style: { height: '8rem' } })
        : !rows.length
          ? h(EmptyState, { title: 'No sandboxes', description: 'This profile has no OpenShell sandboxes yet.' })
          : h(
              'div',
              { style: { display: 'grid', gridTemplateColumns: 'minmax(12rem, 16rem) 1fr', gap: '1rem', alignItems: 'start' } },
              h(SandboxList, { rows, selected, onSelect: setSelected }),
              selected ? h(SandboxDetail, { key: selected, name: selected }) : null
            ),
      h(Library)
    )
  )
}

// ── registration ────────────────────────────────────────────────────────────────────────

export default {
  id: PLUGIN_ID,
  name: 'OpenShell Sandboxes',
  register(ctx) {
    rest = ctx.rest
    os = ctx.os || null
    ctx.registerMany([
      {
        id: 'pane',
        area: PANES_AREA,
        title: 'Sandbox',
        data: { placement: 'right', width: '360px' },
        render: () => h(SandboxPane)
      },
      { id: 'page', area: ROUTES_AREA, data: { path: ROUTE }, render: () => h(FleetPage) },
      { id: 'nav', area: SIDEBAR_NAV_AREA, data: { path: ROUTE, label: 'Sandboxes', codicon: 'shield' } },
      { id: 'chip', area: STATUSBAR_AREAS.right, order: 72, render: () => h(StatusChip) },
      {
        id: 'open',
        area: PALETTE_AREA,
        data: {
          id: 'openshell-sandboxes.open',
          label: 'OpenShell: review sandbox requests',
          keywords: ['sandbox', 'openshell', 'requests', 'approve', 'network', 'autopilot'],
          run: () => host.navigate(ROUTE)
        }
      }
    ])
    startNotifier(ctx, ctx.storage)
  }
}
