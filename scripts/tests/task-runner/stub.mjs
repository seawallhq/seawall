// The runner stub test: it runs .claude/workflows/task-runner.js with a fake
// agent() and checks each flow's result. No npm dependency.
// Usage: node scripts/tests/task-runner/stub.mjs [runner path]
import { readFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import assert from 'node:assert/strict'

const root = resolve(dirname(fileURLToPath(import.meta.url)), '../../..')
const runnerPath = process.argv[2] || resolve(root, '.claude/workflows/task-runner.js')
const source = readFileSync(runnerPath, 'utf8')
if (!source.includes('export const meta =')) throw new Error('no "export const meta =" in ' + runnerPath)
const body = source.replace('export const meta =', 'const meta =')
const AsyncFunction = Object.getPrototypeOf(async function () {}).constructor
const runner = new AsyncFunction('args', 'agent', 'phase', 'log', body)

const RD = '/rounds'
const WT = '/wt'
const REC = WT + '/docs/tasks/t-1'
const DIFF_FILE = REC + '/diff-review.md'
const SPEC_FILE = REC + '/spec-review.md'
const CR_FILE = REC + '/code-review.md'
const LGTM = '[✅ LGTM]'
const P1 = '[P1] a defect'
// Fake heads: distinct 40-hex shas, so that a "Reviewed head:" line that names
// one matches the exact form that the verify step checks.
const hex40 = (tag) => (Buffer.from(tag).toString('hex') + '0'.repeat(40)).slice(0, 40)
const H = Object.fromEntries(['h0', 'h1', 'h1b', 'h2', 'h3', 'h4', 'h5', 'hp', 'hc', 'ht', 'hf', 'hg', 'hx', 'hy', 'hz', 'hr', 'nh', 'nh2', 'lr', 'ob', 'oh', 'nb'].map((t) => [t, hex40(t)]))
const SHAS = { last_reviewed_head: H.lr, old_base: H.ob, old_head: H.oh, new_base: H.nb, new_head: H.nh }

function baseArgs(extra) {
  return {
    task: { uuid: 'u-1', url: 'https://example.invalid/task/u-1', name: 'A task', slug: 'T-1', body: 'Do it.' },
    task_id: 't-1', worktree: WT, branch: 'task/t-1', baseline: 'b0', round_dir: RD,
    egm_lite: '/egm/SKILL.md', prompts_dir: '/prompts', ...extra,
  }
}

function roundFileOf(prompt) {
  const m = /^- round file: (.+)$/m.exec(prompt)
  return m ? m[1] : null
}
const review = (first) => (p) => ({ first_line: first, round_file: roundFileOf(p) })
const ok = (head) => ({ outcome: 'ok', head })
// A triage answer: the verdict line that the triage prompt asks for, read from
// the prompt, so that only the flows that override it run a verdict-fix step.
const VERDICT_LGTM = 'Final verdict: LGTM'
function verdictOf(prompt) {
  if (prompt.includes('end the section with exactly "' + VERDICT_LGTM + '"')) return VERDICT_LGTM
  if (prompt.includes('end the section with "Final verdict: known risks" instead')) return 'Final verdict: known risks'
  return 'Final verdict: findings 1 P1'
}
const triaged = (head, line) => (prompt) => ({ outcome: 'ok', head, final_verdict: line === undefined ? verdictOf(prompt) : line })
const PUBLISH_OK = { outcome: 'ok', head: H.hp, pr_url: 'https://example.invalid/pr/7', pr_number: 7, gate_files_changed: [] }
const NOT_REBASED = { outcome: 'ok', rebased: false, unreviewed: false, head: H.hp }
const CR_CLEAN = { outcome: 'ok', to_fix: 0, contested_important: 0, head: H.hc }
const COUNT_CLEAN = { to_fix: 0, contested_important: 0, to_fix_ids: [], contested_important_ids: [], complete: true }

// The verify answer of clean records, from what the run did: one
// "Reviewed head:" line per diff round that a triage step or the scripted
// rebase wrote, after the rounds of earlier runs in rebase mode, and the head
// of the last step that set one. extra overrides any field.
const EARLIER_HEAD = 'Reviewed head: ' + 'c'.repeat(40)
function verifyAnswer(extra) {
  return (prompt, calls, a) => {
    const heads = []
    if (a.mode === 'rebase') for (let i = 1; i < a.next_round; i++) heads.push(EARLIER_HEAD)
    let head = ''
    for (const c of calls) {
      if (c.label === 'verify' || c.label === 'gate-files' || !c.result) continue
      if (c.label.startsWith('triage:diff-')) {
        const m = /"Reviewed head: ([0-9a-f]{40})"/.exec(c.prompt)
        if (m) heads.push('Reviewed head: ' + m[1])
      }
      if (c.label === 'rebase-clean' && String(c.result.result_line).startsWith('rebase-clean: PASS ')) heads.push('Reviewed head: ' + c.result.round_head)
      if (typeof c.result.head === 'string') head = c.result.head
    }
    return {
      spec_lines: ['Spec review: required'], spec_final: 'Final verdict: LGTM', known_risks: false,
      diff_final: 'Final verdict: LGTM', diff_rounds: heads.length, round_heads: heads,
      cr_blocking: 'Blocking issues: none', head, ...(typeof extra === 'function' ? extra(heads, head) : extra),
    }
  }
}
// The lines a checker copies from a diff-review.md text, by the rules of the
// verify schema: the first non-blank line after each round heading, and the
// last "Final verdict:" line.
function fromDiffText(text) {
  const lines = text.split('\n')
  const heads = []
  let want = false
  let final = ''
  for (const l of lines) {
    if (l.startsWith('## Round ')) { want = true; continue }
    if (want && l.trim()) { heads.push(l); want = false }
    if (l.startsWith('Final verdict:')) final = l
  }
  return { diff_rounds: heads.length, round_heads: heads, diff_final: final }
}

// The answers of a clean run. A value answers every call of its label; an
// array answers one call per item, in order.
function cleanScript() {
  return {
    checklist: { outcome: 'ok', head: H.h0, spec_review_required: true },
    'review:spec-1': review(LGTM),
    'triage:spec-1': triaged(H.h1),
    build: ok(H.h2),
    'review:diff-1': review(LGTM),
    'triage:diff-1': triaged(H.h3),
    publish: PUBLISH_OK,
    'code-review': CR_CLEAN,
    'code-review-count': COUNT_CLEAN,
    'code-review-tail': ok(H.ht),
    rebase: NOT_REBASED,
    verify: verifyAnswer(),
  }
}

async function run(argsValue, script) {
  const calls = []
  const unknown = []
  const used = {}
  async function agent(prompt, opts) {
    const call = { label: opts.label, phase: opts.phase, prompt, result: null }
    calls.push(call)
    if (!(opts.label in script)) {
      unknown.push(opts.label)
      return null
    }
    let a = script[opts.label]
    if (Array.isArray(a)) {
      const i = used[opts.label] || 0
      used[opts.label] = i + 1
      if (i >= a.length) {
        unknown.push(opts.label + '#' + (i + 1))
        return null
      }
      a = a[i]
    }
    call.result = typeof a === 'function' ? a(prompt, calls, argsValue) : a
    return call.result
  }
  const result = await runner(argsValue, agent, () => {}, () => {})
  const labels = calls.map((c) => c.label)
  const prompt = (label) => (calls.find((c) => c.label === label) || {}).prompt || ''
  return { result, calls, labels, unknown, prompt }
}

function esc(r, phaseKey, reasonPart) {
  assert.equal(r.status, 'escalate', 'status: ' + JSON.stringify(r))
  assert.equal(r.phase, phaseKey, 'phase: ' + JSON.stringify(r))
  if (reasonPart) assert.ok(String(r.reason).includes(reasonPart), 'reason "' + r.reason + '" lacks "' + reasonPart + '"')
}
function noUnknown(o) {
  assert.deepEqual(o.unknown, [], 'labels with no answer: ' + o.unknown.join(', '))
}
function ready(o) {
  noUnknown(o)
  assert.equal(o.result.status, 'ready', 'result: ' + JSON.stringify(o.result))
}

const flows = []
const flow = (name, fn) => flows.push({ name, fn })

// args
flow('args: a missing required arg', async () => {
  const a = baseArgs()
  delete a.task
  const o = await run(a, {})
  esc(o.result, 'args', 'missing args.task')
  assert.equal(o.calls.length, 0)
})
flow('args: an unknown mode', async () => {
  esc((await run(baseArgs({ mode: 'other' }), {})).result, 'args', 'unknown args.mode')
})
flow('args: rebase mode without pr_number', async () => {
  esc((await run(baseArgs({ mode: 'rebase', pr_url: 'u', next_round: 3 }), {})).result, 'args', 'pr_number')
})
flow('args: rebase mode without pr_url', async () => {
  esc((await run(baseArgs({ mode: 'rebase', pr_number: 7, next_round: 3 }), {})).result, 'args', 'pr_url')
})
flow('args: rebase mode with next_round 1', async () => {
  esc((await run(baseArgs({ mode: 'rebase', pr_number: 7, pr_url: 'u', next_round: 1 }), {})).result, 'args', 'next_round')
})
flow('args: rebase mode with next_round not an integer', async () => {
  esc((await run(baseArgs({ mode: 'rebase', pr_number: 7, pr_url: 'u', next_round: 2.5 }), {})).result, 'args', 'next_round')
})

// clean run
flow('clean run: ready', async () => {
  const o = await run(baseArgs(), cleanScript())
  ready(o)
  assert.equal(o.result.pr_url, PUBLISH_OK.pr_url)
  assert.equal(o.result.pr_number, 7)
  assert.equal(o.result.head, H.hp)
  assert.deepEqual(o.result.gate_files_changed, [])
  assert.deepEqual(o.result.verdicts.map((v) => v.heading), ['## Round 1', '## Round 1'])
  assert.deepEqual(o.labels, ['checklist', 'review:spec-1', 'triage:spec-1', 'build', 'review:diff-1', 'triage:diff-1', 'publish',
    'code-review', 'code-review-count', 'code-review-tail', 'publish', 'rebase', 'verify'])
})

// spec
flow('spec: P1 in round 1, then LGTM', async () => {
  const s = { ...cleanScript(), 'review:spec-1': review(P1), 'review:spec-2': review(LGTM), 'triage:spec-2': triaged(H.h1b) }
  const o = await run(baseArgs(), s)
  ready(o)
  assert.ok(!o.prompt('triage:spec-2').includes('Final verdict: known risks'))
})
flow('spec: P1 in both rounds, the run goes on with known risks', async () => {
  const s = { ...cleanScript(), 'review:spec-1': review(P1), 'review:spec-2': review(P1), 'triage:spec-2': triaged(H.h1b),
    verify: verifyAnswer({ spec_final: 'Final verdict: known risks', known_risks: true }) }
  const o = await run(baseArgs(), s)
  ready(o)
  assert.ok(o.prompt('triage:spec-2').includes('Final verdict: known risks'))
  assert.ok(!o.labels.includes('review:spec-3'))
})

// diff
flow('diff: P1 in round 1, then LGTM', async () => {
  const s = { ...cleanScript(), 'review:diff-1': review(P1), 'review:diff-2': review(LGTM), 'triage:diff-2': triaged(H.h4) }
  const o = await run(baseArgs(), s)
  ready(o)
  assert.deepEqual(o.result.verdicts.filter((v) => v.review === 'diff').map((v) => v.heading), ['## Round 1', '## Round 2'])
})
flow('diff: P1 in rounds 1 to 3 escalates diff', async () => {
  const s = { ...cleanScript(), 'review:diff-1': review(P1), 'review:diff-2': review(P1), 'review:diff-3': review(P1), 'triage:diff-2': triaged(H.h4), 'triage:diff-3': triaged(H.h5) }
  const o = await run(baseArgs(), s)
  noUnknown(o)
  esc(o.result, 'diff', 'round 3')
  assert.equal(o.result.record_file, DIFF_FILE + ', ## Round 3')
  assert.ok(!o.labels.includes('publish'))
})

// the verdict guard after each triage
flow('verdict: a passing diff round whose triage wrote findings gets one verdict-fix step and is ready', async () => {
  const s = { ...cleanScript(), 'triage:diff-1': triaged(H.h3, 'Final verdict: findings 2 P3'), 'verdict-fix:diff-1': triaged(H.hx, VERDICT_LGTM) }
  const o = await run(baseArgs(), s)
  ready(o)
  assert.deepEqual(o.labels.slice(4, 8), ['review:diff-1', 'triage:diff-1', 'verdict-fix:diff-1', 'publish'])
  const p = o.prompt('verdict-fix:diff-1')
  assert.ok(p.includes(DIFF_FILE + ', ## Round 1'), 'the fix prompt does not name the records file')
  assert.ok(p.includes('"' + VERDICT_LGTM + '"'), 'the fix prompt does not ask for Final verdict: LGTM')
  assert.ok(p.includes('"Final verdict: findings 2 P3"'), 'the fix prompt does not quote the wrong line')
  assert.ok(!p.includes('diff-round-2.diff'), 'the fix of a passing round writes a next diff file')
  assert.equal(o.calls.find((c) => c.label === 'verdict-fix:diff-1').phase, 'Diff')
})
flow('verdict: a verdict-fix step that returns the wrong line again escalates diff', async () => {
  const s = { ...cleanScript(), 'triage:diff-1': triaged(H.h3, 'Final verdict: findings 2 P3'), 'verdict-fix:diff-1': triaged(H.hx, 'Final verdict: findings 2 P3') }
  const o = await run(baseArgs(), s)
  noUnknown(o)
  esc(o.result, 'diff', '"Final verdict: findings 2 P3" after the verdict-fix step')
  assert.ok(o.result.reason.includes(DIFF_FILE), 'the reason does not name the records file')
  assert.equal(o.result.record_file, DIFF_FILE + ', ## Round 1')
  assert.equal(o.labels.filter((l) => l.startsWith('verdict-fix')).length, 1)
  assert.ok(!o.labels.includes('publish'))
})
flow('verdict: a passing spec round whose triage wrote findings gets a verdict-fix step', async () => {
  const s = { ...cleanScript(), 'triage:spec-1': triaged(H.h1, 'Final verdict: findings 1 P3'), 'verdict-fix:spec-1': triaged(H.hx, VERDICT_LGTM) }
  const o = await run(baseArgs(), s)
  ready(o)
  assert.deepEqual(o.labels.slice(2, 5), ['triage:spec-1', 'verdict-fix:spec-1', 'build'])
  assert.ok(o.prompt('verdict-fix:spec-1').includes(SPEC_FILE + ', ## Round 1'))
})
flow('verdict: the last failing spec round asks for known risks only, and its verdict-fix step adds the Known risks section', async () => {
  const s = { ...cleanScript(), 'review:spec-1': review(P1), 'review:spec-2': review(P1), 'triage:spec-2': triaged(H.h1b, 'Final verdict: findings 1 P1'),
    'verdict-fix:spec-2': triaged(H.hx, 'Final verdict: known risks'),
    verify: verifyAnswer({ spec_final: 'Final verdict: known risks', known_risks: true }) }
  const o = await run(baseArgs(), s)
  ready(o)
  assert.ok(!o.prompt('triage:spec-2').includes('with a count'))
  assert.ok(o.prompt('triage:spec-2').includes('end the section with exactly "Final verdict: known risks"'))
  assert.ok(o.prompt('verdict-fix:spec-2').includes('"## Known risks" section'))
})
flow('verdict: a failing diff round whose triage wrote LGTM is fixed before the next round, which reviews the fix head', async () => {
  const s = { ...cleanScript(), 'review:diff-1': review(P1), 'triage:diff-1': triaged(H.h3, VERDICT_LGTM),
    'verdict-fix:diff-1': triaged(H.hx, 'Final verdict: findings 1 P1'), 'review:diff-2': review(LGTM), 'triage:diff-2': triaged(H.h4) }
  const o = await run(baseArgs(), s)
  ready(o)
  const p = o.prompt('verdict-fix:diff-1')
  assert.ok(p.includes('"Final verdict: findings "'), 'the fix prompt does not ask for a findings line')
  assert.ok(p.includes('scripts/check.sh') && p.includes(RD + '/diff-round-2.diff'), 'the fix does not rerun the check and the next diff file')
  assert.ok(o.prompt('review:diff-2').includes('- head: ' + H.hx), 'the next round does not review the fix head')
  assert.ok(o.prompt('triage:diff-2').includes('"Reviewed head: ' + H.hx + '"'))
})
flow('verdict: a passing round with the right line runs no verdict-fix step', async () => {
  const o = await run(baseArgs(), cleanScript())
  ready(o)
  assert.ok(!o.labels.some((l) => l.startsWith('verdict-fix')))
})
flow('verdict: a triage answer without final_verdict escalates', async () => {
  const o = await run(baseArgs(), { ...cleanScript(), 'triage:diff-1': ok(H.h3) })
  esc(o.result, 'diff', 'agent failed: triage:diff-1')
  assert.equal(o.result.round_file, RD + '/diff-round-1.md')
})
flow('verdict: the triage prompt keeps LGTM for P2 and P3 findings and runs check_docs.py', async () => {
  const o = await run(baseArgs(), { ...cleanScript(), 'review:diff-1': review(P1), 'review:diff-2': review(LGTM), 'triage:diff-2': triaged(H.h4) })
  ready(o)
  const passed = o.prompt('triage:diff-2')
  assert.ok(passed.includes('P2 and P3 findings do not change "' + VERDICT_LGTM + '"'))
  assert.ok(passed.includes('end the section with exactly "' + VERDICT_LGTM + '"'))
  assert.ok(passed.includes('Run python3 scripts/check_docs.py ' + DIFF_FILE))
  assert.ok(passed.includes('Return the head sha and final_verdict'))
  assert.ok(!o.prompt('triage:diff-1').includes('do not change "' + VERDICT_LGTM + '"'), 'a failing round keeps LGTM')
})

// agent failures
flow('failure: a builder step that returns null escalates with its phase', async () => {
  const o = await run(baseArgs(), { ...cleanScript(), build: null })
  esc(o.result, 'build', 'agent failed: build')
  assert.equal(o.result.round_file, null)
})
flow('failure: a triage step that returns null names the round file', async () => {
  const o = await run(baseArgs(), { ...cleanScript(), 'triage:diff-1': null })
  esc(o.result, 'diff', 'agent failed: triage:diff-1')
  assert.equal(o.result.round_file, RD + '/diff-round-1.md')
})
flow('item 2: a reviewer that returns null names the expected round file', async () => {
  const o = await run(baseArgs(), { ...cleanScript(), 'review:diff-1': null })
  esc(o.result, 'diff', 'agent failed: review:diff-1')
  assert.equal(o.result.round_file, RD + '/diff-round-1.md')
  assert.equal(o.result.record_file, DIFF_FILE + ', ## Round 1')
})
flow('item 2: a reviewer result without first_line names the expected round file', async () => {
  const o = await run(baseArgs(), { ...cleanScript(), 'review:spec-1': (p) => ({ round_file: roundFileOf(p) }) })
  esc(o.result, 'spec', 'agent failed: review:spec-1')
  assert.equal(o.result.round_file, RD + '/spec-round-1.md')
  assert.equal(o.result.record_file, SPEC_FILE + ', ## Round 1')
})
flow('item 3: a reviewer that reports another file names both paths', async () => {
  const other = '/elsewhere/diff-round-9.md'
  const o = await run(baseArgs(), { ...cleanScript(), 'review:diff-1': { first_line: LGTM, round_file: other } })
  esc(o.result, 'diff', 'agent failed: reviewer wrote')
  assert.equal(o.result.round_file, other)
  assert.ok(o.result.reason.includes(other) && o.result.reason.includes(RD + '/diff-round-1.md'))
})

// code review
flow('code review: unavailable', async () => {
  const o = await run(baseArgs(), { ...cleanScript(), 'code-review': { ...CR_CLEAN, outcome: 'unavailable' } })
  esc(o.result, 'code-review', 'unavailable')
  assert.equal(o.result.record_file, CR_FILE)
})
flow('code review: a contested important finding escalates', async () => {
  const o = await run(baseArgs(), { ...cleanScript(), 'code-review': { ...CR_CLEAN, contested_important: 1 } })
  esc(o.result, 'code-review', 'contested important')
  assert.ok(!o.labels.includes('code-review-fixes'))
})
flow('code review: to_fix 1 runs the fixes and one fix-diff round', async () => {
  const s = { ...cleanScript(), 'code-review': { ...CR_CLEAN, to_fix: 1 }, 'code-review-count': { ...COUNT_CLEAN, to_fix: 1 },
    'code-review-fixes': ok(H.hf), 'review:diff-2-fix-diff': review(LGTM), 'triage:diff-2': triaged(H.hg) }
  const o = await run(baseArgs(), s)
  ready(o)
  assert.equal(o.result.verdicts.at(-1).heading, '## Round 2 (fix-diff)')
  assert.ok(o.prompt('review:diff-2-fix-diff').includes('git diff ' + H.h2 + ' '))
  assert.ok(o.labels.indexOf('code-review-count') < o.labels.indexOf('code-review-fixes'))
})
flow('code review: a P1 in the fix-diff round escalates fix-diff', async () => {
  const s = { ...cleanScript(), 'code-review': { ...CR_CLEAN, to_fix: 1 }, 'code-review-count': { ...COUNT_CLEAN, to_fix: 1 },
    'code-review-fixes': ok(H.hf), 'review:diff-2-fix-diff': review(P1), 'triage:diff-2': triaged(H.hg) }
  const o = await run(baseArgs(), s)
  noUnknown(o)
  esc(o.result, 'fix-diff', 'P0 or P1 in the fix-diff round')
})
flow('item 4: counts that differ from code-review.md escalate before the fixes', async () => {
  const s = { ...cleanScript(), 'code-review': { ...CR_CLEAN, to_fix: 1 }, 'code-review-count': { ...COUNT_CLEAN, to_fix: 2, to_fix_ids: ['1', 'a.py:3'] } }
  const o = await run(baseArgs(), s)
  esc(o.result, 'code-review', 'to_fix 2')
  esc(o.result, 'code-review', 'the count check counted to_fix ids [1, a.py:3] and contested_important ids []')
  assert.equal(o.result.record_file, CR_FILE)
  assert.ok(!o.labels.includes('code-review-fixes'))
})
flow('item 4: an incomplete code-review.md escalates', async () => {
  const o = await run(baseArgs(), { ...cleanScript(), 'code-review-count': { ...COUNT_CLEAN, complete: false } })
  esc(o.result, 'code-review', 'not complete')
  assert.ok(!o.labels.includes('code-review-tail'))
})
flow('item 4: the count prompt leaves out contested findings with an Accepted by: line', async () => {
  const o = await run(baseArgs(), cleanScript())
  ready(o)
  assert.ok(o.prompt('code-review-count').includes('without an "Accepted by:" line'))
})
flow('code review: a forked skill run is followed by its instructions under a note', async () => {
  const o = await run(baseArgs(), cleanScript())
  ready(o)
  const p = o.prompt('code-review')
  assert.ok(p.includes('If the Skill tool result holds no review text'), 'no forked-skill line in the code-review prompt')
  assert.ok(p.includes('the skill ran forked and returned no text, and the output comes from its instructions run again at level medium'), 'no note in the code-review prompt')
  assert.ok(p.includes('When you cannot read the skill\'s instructions, return outcome "unavailable"'))
  assert.ok(p.includes('The pull request is a draft on purpose until this review is recorded. If the skill declines to review it, or stops because it is a draft, return outcome "unavailable" and change nothing.'), 'no draft line in the code-review prompt')
  const c = o.prompt('code-review-count')
  assert.ok(c.includes('count it as the code-review skill output'), 'the count prompt does not accept the output under the note')
  assert.ok(c.includes('to_fix_ids and contested_important_ids'))
})

// publish
flow('publish: a check.sh failure gets one fix and the owed round', async () => {
  const s = { ...cleanScript(), publish: [{ outcome: 'fixed', head: H.hx }, PUBLISH_OK, PUBLISH_OK],
    'review:diff-2': review(LGTM), 'triage:diff-2': triaged(H.hy) }
  const o = await run(baseArgs(), s)
  ready(o)
  assert.deepEqual(o.labels.slice(5, 10), ['triage:diff-1', 'publish', 'review:diff-2', 'triage:diff-2', 'publish'])
})
flow('publish: a second check.sh failure escalates', async () => {
  const s = { ...cleanScript(), publish: [{ outcome: 'fixed', head: H.hx }, { outcome: 'fixed', head: H.hz }],
    'review:diff-2': review(LGTM), 'triage:diff-2': triaged(H.hy) }
  const o = await run(baseArgs(), s)
  noUnknown(o)
  esc(o.result, 'finish', 'check failed after a fix')
})

// rebase
const rebased = (extra) => ({ outcome: 'ok', rebased: true, unreviewed: false, head: H.nh, clean: true, range_diff_file: RD + '/diff-round-2.range-diff', ...SHAS, ...extra })
function rebaseScript(first) {
  return { ...cleanScript(), rebase: [first, NOT_REBASED], 'review:diff-2-rebase': review(LGTM), 'triage:diff-2': triaged(H.hr) }
}
flow('rebase: a clean rebase gets the range-diff round', async () => {
  const o = await run(baseArgs(), rebaseScript(rebased()))
  ready(o)
  const p = o.prompt('review:diff-2-rebase')
  assert.ok(p.includes('- range-diff file: ' + RD + '/diff-round-2.range-diff'))
  assert.ok(p.includes('old base: ' + H.ob + ', old head: ' + H.oh + ', new base: ' + H.nb + ', new head: ' + H.nh))
  assert.ok(p.includes('- last reviewed head: ' + H.lr))
  assert.ok(!p.includes('- diff file: '))
  assert.equal(o.result.verdicts.at(-1).heading, '## Round 2 (rebase)')
})
for (const [name, extra] of [
  ['rebase: a conflict gets the whole-diff round', { clean: false }],
  ['rebase: a commit after the rebase gets the whole-diff round', { head: H.nh2 }],
  ['item 6: another range_diff_file gets the whole-diff round', { range_diff_file: RD + '/diff-round-7.range-diff' }],
]) {
  flow(name, async () => {
    const o = await run(baseArgs(), rebaseScript(rebased(extra)))
    ready(o)
    const p = o.prompt('review:diff-2-rebase')
    assert.ok(p.includes('- diff file: ' + RD + '/diff-round-2.diff'), 'no whole diff file in the rebase prompt')
    assert.ok(!p.includes('- range-diff file: '))
  })
}
flow('item 8: unreviewed code, origin/main not moved, escalates', async () => {
  const o = await run(baseArgs(), rebaseScript({ ...NOT_REBASED, unreviewed: true }))
  esc(o.result, 'rebase', 'unreviewed code')
  assert.equal(o.result.reason, 'unreviewed code')
  assert.ok(!o.labels.some((l) => l.endsWith('-rebase')))
})
flow('item 8: unreviewed code, origin/main moved, escalates', async () => {
  const o = await run(baseArgs(), rebaseScript(rebased({ unreviewed: true, clean: false })))
  esc(o.result, 'rebase', 'unreviewed code: the builder rebased anyway, so the worktree holds an unpushed rebased head, reset it to the old head first')
  assert.ok(!o.labels.some((l) => l.endsWith('-rebase')))
  assert.ok(o.prompt('rebase').includes('If unreviewed is true, change nothing, whatever the fetch shows'))
})

// rebase mode
const rebaseArgs = (extra) => baseArgs({ mode: 'rebase', pr_number: 7, pr_url: 'https://example.invalid/pr/7', next_round: 4, ...extra })
const NEW_HEAD = 'a'.repeat(40)
const OLD_HEAD = 'b'.repeat(40)
const clean = (line, code, extra) => ({ outcome: 'ok', result_line: line, exit_code: code, head: OLD_HEAD, heading: '', ...extra })
const MISSING = clean('MISSING', -1)
// The scripted round names the rebased head, the parent of the records commit
// that the script pushes, so the round head differs from the pushed head.
const ROUND_HEAD = 'd'.repeat(40)
const CLEAN_PASS = clean('rebase-clean: PASS ' + NEW_HEAD, 0, { head: NEW_HEAD, heading: '## Round 4 (rebase)', round_head: ROUND_HEAD })
const GATES = { 'gate-files': { outcome: 'ok', head: NEW_HEAD, gate_files_changed: [] }, verify: verifyAnswer() }
// Today's rebase flow after the scripted step: the rebase, its round and the publish.
const fallbackScript = (first) => ({ 'rebase-clean': first, rebase: [rebased({ range_diff_file: RD + '/diff-round-4.range-diff' }), NOT_REBASED],
  'review:diff-4-rebase': review(LGTM), 'triage:diff-4': triaged(H.hr), publish: PUBLISH_OK, verify: verifyAnswer() })

flow('rebase mode: before main has the script, ready after one clean round', async () => {
  const o = await run(rebaseArgs(), fallbackScript(MISSING))
  ready(o)
  assert.deepEqual(o.labels, ['rebase-clean', 'rebase', 'review:diff-4-rebase', 'triage:diff-4', 'publish', 'rebase', 'verify'])
  assert.ok(o.prompt('review:diff-4-rebase').includes('- range-diff file: '))
})
flow('rebase mode: a P1 in its round escalates', async () => {
  const s = { 'rebase-clean': MISSING, rebase: [rebased({ range_diff_file: RD + '/diff-round-4.range-diff' })], 'review:diff-4-rebase': review(P1), 'triage:diff-4': triaged(H.hr) }
  const o = await run(rebaseArgs(), s)
  noUnknown(o)
  esc(o.result, 'rebase', 'P0 or P1 in the rebase round')
  assert.equal(o.result.record_file, DIFF_FILE + ', ## Round 4 (rebase)')
})
flow('rebase mode: origin/main an ancestor, no round, the gate files listed', async () => {
  const s = { 'rebase-clean': MISSING, rebase: NOT_REBASED, 'gate-files': { outcome: 'ok', head: H.hp, gate_files_changed: ['scripts/lib/git-env.sh'] }, verify: verifyAnswer() }
  const o = await run(rebaseArgs(), s)
  ready(o)
  assert.deepEqual(o.labels, ['rebase-clean', 'rebase', 'gate-files', 'verify'])
  assert.deepEqual(o.result.gate_files_changed, ['scripts/lib/git-env.sh'])
})
flow('rebase-clean: PASS is ready with the scripted round and no reviewer', async () => {
  const o = await run(rebaseArgs(), { 'rebase-clean': CLEAN_PASS, ...GATES })
  ready(o)
  assert.deepEqual(o.labels, ['rebase-clean', 'gate-files', 'verify'])
  assert.equal(o.result.head, NEW_HEAD)
  assert.deepEqual(o.result.verdicts, [{ review: 'diff', heading: '## Round 4 (rebase)', first_line: LGTM }])
  const p = o.prompt('rebase-clean')
  assert.ok(p.includes('git show origin/main:scripts/rebase-clean.sh'), 'the prompt does not run the copy on origin/main')
  assert.ok(p.includes('bash <file> t-1 --round 4 '), 'no --round 4 in the prompt')
  assert.ok(p.includes('TASK_ROUND_DIR=' + RD + ' '))
  assert.ok(!p.includes('one blocking command'), 'the script still runs in one blocking command')
  assert.ok(p.includes('This step is the one exception to the wait rule above'))
  assert.ok(p.includes('as a background command of your shell tool'))
  assert.ok(p.includes('If ' + RD + '/rebase-clean-4.pid exists and kill -0 "$(cat ' + RD + '/rebase-clean-4.pid)" succeeds'), 'no kill -0 test of the pid file')
  assert.ok(p.includes('remove ' + RD + '/rebase-clean-4.pid, ' + RD + '/rebase-clean-4.exit, ' + RD + '/rebase-clean-4.exit.tmp and ' + RD + '/rebase-clean-4.log'), 'no removal of the files of an earlier run')
  assert.ok(p.includes("bash -c 'echo $$ > " + RD + '/rebase-clean-4.pid; TASK_ROUND_DIR='), 'the background command writes no pid file')
  assert.ok(p.includes('echo $? > ' + RD + '/rebase-clean-4.exit.tmp; mv ' + RD + '/rebase-clean-4.exit.tmp ' + RD + "/rebase-clean-4.exit'"), 'the exit file is not written through .exit.tmp and mv')
  assert.ok(p.includes('at most 5 wait commands, each with a timeout of 600000 ms and a loop of at most 8 checks of sleep 60 and test -f ' + RD + '/rebase-clean-4.exit that stops as soon as the file exists'), 'the wait commands have no timeout or do not stop at the exit file')
  assert.ok(p.includes('40 minutes'))
  assert.ok(!p.includes('pgrep'))
  assert.ok(!p.includes('--onto'))
})
flow('rebase-clean: PASS checks the round head, not the pushed records commit', async () => {
  const o = await run(rebaseArgs(), { 'rebase-clean': CLEAN_PASS, ...GATES })
  ready(o)
  const v = o.calls.find((c) => c.label === 'verify').result
  assert.equal(v.round_heads[v.round_heads.length - 1], 'Reviewed head: ' + ROUND_HEAD)
  assert.equal(v.head, NEW_HEAD)
  assert.ok(o.prompt('rebase-clean').includes('round_head: when result_line starts with "rebase-clean: PASS ", git rev-parse HEAD^'))
  const bad = await run(rebaseArgs(), { 'rebase-clean': CLEAN_PASS, ...GATES, verify: verifyAnswer((h) => ({ round_heads: [...h.slice(0, -1), 'Reviewed head: ' + NEW_HEAD] })) })
  esc(bad.result, 'verify', 'not the head of the last round of this run, ' + ROUND_HEAD)
})
for (const rh of ['', NEW_HEAD, 'xyz']) {
  flow('rebase-clean: PASS with round_head ' + JSON.stringify(rh) + ' escalates', async () => {
    const o = await run(rebaseArgs(), { 'rebase-clean': { ...CLEAN_PASS, round_head: rh }, ...GATES })
    assert.equal(o.result.status, 'escalate')
    assert.equal(o.result.phase, 'rebase')
    assert.ok(o.result.reason.includes('is not the full sha of the commit before the records commit'), o.result.reason)
  })
}
flow('rebase-clean: UP-TO-DATE is ready with no round', async () => {
  const o = await run(rebaseArgs(), { 'rebase-clean': clean('rebase-clean: UP-TO-DATE ' + OLD_HEAD, 0), ...GATES })
  ready(o)
  assert.deepEqual(o.labels, ['rebase-clean', 'gate-files', 'verify'])
  assert.deepEqual(o.result.verdicts, [])
  assert.equal(o.result.head, OLD_HEAD)
})
for (const [line, code] of [
  ['rebase-clean: NOT-CLEAN conflict', 2],
  ['rebase-clean: NOT-CLEAN range-diff', 2],
  ['rebase-clean: CHECK-FAIL ruff', 3],
]) {
  flow('rebase-clean: ' + line.slice(14) + ' runs the rebase step and its round', async () => {
    const o = await run(rebaseArgs(), fallbackScript(clean(line, code)))
    ready(o)
    assert.deepEqual(o.labels, ['rebase-clean', 'rebase', 'review:diff-4-rebase', 'triage:diff-4', 'publish', 'rebase', 'verify'])
    assert.equal(o.result.verdicts.at(-1).heading, '## Round 4 (rebase)')
  })
}
flow('rebase-clean: NOT-CLEAN unreviewed escalates unreviewed code in the rebase step', async () => {
  const o = await run(rebaseArgs(), { 'rebase-clean': clean('rebase-clean: NOT-CLEAN unreviewed', 2), rebase: { ...NOT_REBASED, unreviewed: true } })
  esc(o.result, 'rebase', 'unreviewed code')
  assert.equal(o.result.reason, 'unreviewed code')
  assert.deepEqual(o.labels, ['rebase-clean', 'rebase'])
})
flow('rebase-clean: ERROR push escalates, the worktree at the old head', async () => {
  const o = await run(rebaseArgs(), { 'rebase-clean': clean('rebase-clean: ERROR push', 1) })
  esc(o.result, 'rebase', 'rebase-clean: ERROR push: the push failed, and the worktree is back at the old head')
  assert.equal(o.result.record_file, DIFF_FILE)
  assert.deepEqual(o.labels, ['rebase-clean'])
})
flow('rebase-clean: ERROR pr-body escalates, the body stale', async () => {
  const o = await run(rebaseArgs(), { 'rebase-clean': clean('rebase-clean: ERROR pr-body', 1, { head: NEW_HEAD }) })
  esc(o.result, 'rebase', 'the branch is pushed, and the check.sh: PASS line of the pull request body is stale')
})
flow('rebase-clean: RUNNING escalates with the exit file, no rebase step', async () => {
  const o = await run(rebaseArgs(), { 'rebase-clean': clean('RUNNING', -1) })
  esc(o.result, 'rebase', 'rebase-clean: an earlier rebase-clean.sh run of this task still runs; wait for ' + RD + '/rebase-clean-4.exit')
  assert.deepEqual(o.labels, ['rebase-clean'])
})
flow('rebase-clean: TIMEOUT escalates with the log, no rebase step', async () => {
  const o = await run(rebaseArgs(), { 'rebase-clean': clean('TIMEOUT', -1) })
  esc(o.result, 'rebase', 'no result line after 40 minutes')
  assert.ok(o.result.reason.includes('check its log ' + RD + '/rebase-clean-4.log and the branch'))
  assert.equal(o.result.record_file, DIFF_FILE)
  assert.deepEqual(o.labels, ['rebase-clean'])
})
flow('rebase-clean: no result line escalates', async () => {
  const o = await run(rebaseArgs(), { 'rebase-clean': clean('some other output', 0) })
  esc(o.result, 'rebase', 'no result line')
  assert.deepEqual(o.labels, ['rebase-clean'])
})
flow('rebase-clean: an agent that returns nothing escalates', async () => {
  const o = await run(rebaseArgs(), { 'rebase-clean': null })
  esc(o.result, 'rebase', 'agent failed: rebase-clean')
})
flow('rebase-clean: a round heading other than the next round escalates', async () => {
  const o = await run(rebaseArgs(), { 'rebase-clean': { ...CLEAN_PASS, heading: '## Round 5 (rebase)' }, ...GATES })
  esc(o.result, 'rebase', 'the round heading is "## Round 5 (rebase)", not "## Round 4 (rebase)"')
  assert.deepEqual(o.labels, ['rebase-clean'])
})
flow('rebase-clean: an exit code that does not match the line escalates', async () => {
  const o = await run(rebaseArgs(), { 'rebase-clean': { ...CLEAN_PASS, exit_code: 2 }, ...GATES })
  esc(o.result, 'rebase', 'exit code 2 does not match')
})
flow('rebase-clean: a PASS head other than HEAD escalates', async () => {
  const o = await run(rebaseArgs(), { 'rebase-clean': { ...CLEAN_PASS, head: OLD_HEAD }, ...GATES })
  esc(o.result, 'rebase', 'is not HEAD')
})
flow('rebase-clean: args.onto goes to the script', async () => {
  const o = await run(rebaseArgs({ onto: 'abc1234' }), { 'rebase-clean': CLEAN_PASS, ...GATES })
  ready(o)
  assert.ok(o.prompt('rebase-clean').includes('bash <file> t-1 --round 4 --onto abc1234 '))
})
flow('args: an args.onto that is not a sha', async () => {
  esc((await run(rebaseArgs({ onto: 'main; rm -rf /' }), {})).result, 'args', 'args.onto')
})
flow('full run: no rebase-clean step', async () => {
  const o = await run(baseArgs(), cleanScript())
  ready(o)
  assert.ok(!o.labels.includes('rebase-clean'))
})

// verify: the exact lines before ready
const withVerify = (extra) => ({ ...cleanScript(), verify: verifyAnswer(extra) })
for (const [name, extra, file, part] of [
  ['a diff verdict with extra text', { diff_final: 'Final verdict: LGTM (see followups)' }, DIFF_FILE, '"Final verdict: LGTM (see followups)"'],
  ['a diff verdict with a trailing space', { diff_final: 'Final verdict: LGTM ' }, DIFF_FILE, '"Final verdict: LGTM "'],
  ['a blocking line with a full stop', { cr_blocking: 'Blocking issues: none.' }, CR_FILE, '"Blocking issues: none."'],
  ['a round whose first line is not its Reviewed head', { round_heads: [LGTM] }, DIFF_FILE, 'is "' + LGTM + '", not "Reviewed head: <full sha>"'],
  ['a last Reviewed head other than the head this run reviewed', { round_heads: ['Reviewed head: ' + 'd'.repeat(40)] }, DIFF_FILE, 'not the head of the last round of this run, ' + H.h2],
  ['known risks without a Known risks section', { spec_final: 'Final verdict: known risks', known_risks: false }, REC + '/egm_lite_checklist.md', 'no "## Known risks" section'],
  ['two Spec review lines', { spec_lines: ['Spec review: required', 'Spec review: not required'] }, REC + '/egm_lite_checklist.md', 'exactly one line'],
  ['a required spec review that ends with findings', { spec_final: 'Final verdict: findings 1 P1' }, SPEC_FILE, '"Final verdict: findings 1 P1"'],
  ['a head other than the head of the last step', { head: 'e'.repeat(40) }, REC, 'HEAD is ' + 'e'.repeat(40)],
  ['round headings without a first line each', (h) => ({ diff_rounds: h.length + 1 }), DIFF_FILE, '"## Round " headings'],
]) {
  flow('verify: ' + name + ' escalates verify', async () => {
    const o = await run(baseArgs(), withVerify(extra))
    noUnknown(o)
    esc(o.result, 'verify', part)
    assert.equal(o.result.record_file, file)
    assert.equal(o.labels.at(-1), 'verify')
  })
}
flow('verify: the checker changes nothing and copies the lines exactly', async () => {
  const o = await run(baseArgs(), cleanScript())
  ready(o)
  const p = o.prompt('verify')
  assert.ok(p.includes('Change nothing and make no commit.'))
  assert.ok(p.includes('Copy each line exactly as the file holds it, trailing spaces included'))
  assert.equal(o.calls.find((c) => c.label === 'verify').phase, 'Verify')
})
flow('verify: Spec review: not required with no spec-review.md is ready', async () => {
  const s = { ...withVerify({ spec_lines: ['Spec review: not required'], spec_final: '' }), checklist: { outcome: 'ok', head: H.h0, spec_review_required: false } }
  const o = await run(baseArgs(), s)
  ready(o)
  assert.ok(!o.labels.includes('review:spec-1'))
})
flow('verify: a reviewer\'s own Reviewed head line after the builder\'s line is ready', async () => {
  const text = (heads) => ['# Diff review: T-1', '', '## Round 1', '', heads[0], '', LGTM, '', 'Reviewed head: ' + heads[0].slice(15) + ', diff against b0', '', '### Triage', '', 'None.', '', 'Final verdict: LGTM', ''].join('\n')
  const o = await run(baseArgs(), withVerify((heads) => fromDiffText(text(heads))))
  ready(o)
})
flow('verify: Final verdict: known risks with a Known risks section is ready', async () => {
  ready(await run(baseArgs(), withVerify({ spec_final: 'Final verdict: known risks', known_risks: true })))
})
flow('verify: rebase mode checks the scripted round head after gate-files', async () => {
  const o = await run(rebaseArgs(), { 'rebase-clean': CLEAN_PASS, ...GATES, verify: verifyAnswer((h) => ({ round_heads: [...h.slice(0, -1), 'Reviewed head: ' + OLD_HEAD] })) })
  esc(o.result, 'verify', 'not the head of the last round of this run, ' + ROUND_HEAD)
  assert.deepEqual(o.labels, ['rebase-clean', 'gate-files', 'verify'])
})

// builder brief and publish prompt
flow('brief: verdict lines stand alone, no stacking, only the code review writes code-review.md', async () => {
  const o = await run(baseArgs(), cleanScript())
  ready(o)
  const p = o.prompt('build')
  assert.ok(p.includes('stand alone, exactly as AGENTS.md gives them: nothing before or after them on the line'))
  assert.ok(p.includes('return outcome "escalate" with the reason "dependency not merged: <task or branch>". Never base the branch on another task\'s branch'))
  assert.ok(p.includes('such as a task that this one depends on and that has not merged'))
  assert.ok(p.includes('Only the code-review step creates ' + CR_FILE + '.'))
  assert.ok(p.includes('runs the writing audit on each changed document: the better-writing, no-ai-slop and humanizer skills in full, in that order.'))
  assert.ok(p.includes('return outcome "escalate" with the reason "writing skill unavailable: <name>".'))
})
flow('publish: the second publish reads the body with gh stderr dropped', async () => {
  const o = await run(baseArgs(), cleanScript())
  ready(o)
  const pubs = o.calls.filter((c) => c.label === 'publish').map((c) => c.prompt)
  assert.equal(pubs.length, 2)
  assert.ok(pubs[1].includes('gh pr view 7 --json body --jq .body 2>/dev/null > <file>'))
  assert.ok(pubs[1].includes('gh pr edit 7 --body-file <file>'))
})
const READY_ITEM = 'gh pr view 7 --json isDraft --jq .isDraft, and when it prints true, gh pr ready 7.'
flow('publish: the first publish opens a draft, the publish after the code review marks it ready', async () => {
  const o = await run(baseArgs(), cleanScript())
  ready(o)
  const pubs = o.calls.filter((c) => c.label === 'publish').map((c) => c.prompt)
  assert.equal(pubs.length, 2)
  assert.ok(pubs[0].includes('gh pr create --draft --base main --head '), 'the first publish does not open a draft')
  assert.ok(!pubs[0].includes('gh pr ready'), 'the first publish marks the pull request ready')
  assert.ok(!pubs[0].includes('isDraft'), 'the first publish reads isDraft')
  assert.ok(pubs[1].includes(READY_ITEM), 'the publish after the code review does not mark it ready')
  assert.ok(pubs[1].includes('return outcome escalate with reason "gh pr ready failed"'))
  assert.ok(!pubs[1].includes('gh pr create'))
})
flow('publish: a rebase-phase publish in normal mode marks it ready', async () => {
  const o = await run(baseArgs(), rebaseScript(rebased()))
  ready(o)
  const pubs = o.calls.filter((c) => c.label === 'publish').map((c) => c.prompt)
  assert.equal(pubs.length, 3)
  assert.ok(pubs[2].includes(READY_ITEM), 'the rebase-phase publish does not mark it ready')
})
flow('publish: a rebase-mode publish marks it ready', async () => {
  const o = await run(rebaseArgs(), fallbackScript(MISSING))
  ready(o)
  const pubs = o.calls.filter((c) => c.label === 'publish').map((c) => c.prompt)
  assert.equal(pubs.length, 1)
  assert.ok(pubs[0].includes(READY_ITEM), 'the rebase-mode publish does not mark it ready')
})

let failed = 0
for (const f of flows) {
  try {
    await f.fn()
    console.log('ok   ' + f.name)
  } catch (e) {
    failed++
    console.log('FAIL ' + f.name + ': ' + (e && e.message ? e.message.split('\n')[0] : e))
  }
}
console.log((flows.length - failed) + ' of ' + flows.length + ' flows passed')
process.exit(failed ? 1 : 0)
