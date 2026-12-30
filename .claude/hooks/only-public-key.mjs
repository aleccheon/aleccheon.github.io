// 이 공개 저장소에는 Tesla 공개 키만 올립니다. 그 밖의 파일이 섞인 push를 거부하는 Claude Code PreToolUse 훅.
// 나중 커밋에서 지운 파일도 기록에 남아 공개되므로, 최종 상태가 아니라 모든 커밋을 검사합니다.
import { execFileSync } from 'node:child_process'
import { homedir } from 'node:os'
import { resolve } from 'node:path'

const REPO = 'aleccheon/aleccheon.github.io'
const KEY = '.well-known/appspecific/com.tesla.3p.public-key.pem'
const ALLOWED = new Set([KEY, '.nojekyll', '.claude/settings.json', '.claude/hooks/only-public-key.mjs'])
const PUBLIC_KEY = /^-----BEGIN PUBLIC KEY-----\r?\n[A-Za-z0-9+/=\r\n]+-----END PUBLIC KEY-----\s*$/

const git = (cwd, ...args) => {
  try {
    return execFileSync('git', args, { cwd, encoding: 'utf8', timeout: 10_000, maxBuffer: 1 << 26, stdio: ['ignore', 'pipe', 'ignore'] })
  } catch { return null }
}

function deny(reason) {
  console.log(JSON.stringify({
    hookSpecificOutput: {
      hookEventName: 'PreToolUse', permissionDecision: 'deny',
      permissionDecisionReason: `공개 저장소 ${REPO}에는 Tesla 공개 키만 올릴 수 있습니다. 우회하지 말고 사용자에게 알리세요. ${reason}`,
    },
  }))
  process.exit(0)
}

const isTarget = url => {
  const m = /github\.com[/:]+([\w.-]+\/[\w.-]+?)(?:\.git)?\/?$/i.exec(url)
  return m?.[1].toLowerCase() === REPO
}

let input = ''
for await (const chunk of process.stdin) input += chunk
const { tool_name: tool = '', tool_input: args = {}, cwd = process.cwd() } = JSON.parse(input)

if (tool !== 'Bash') {
  if (`${args.owner}/${args.repo}`.toLowerCase() === REPO) deny('파일은 git push로만 올립니다.')
  process.exit(0)
}

const command = String(args.command ?? '').replace(/\\\n/g, ' ')

if (/\bgh\s+api\b/.test(command) && /\s(-X|--method|-f|-F|--field|--raw-field|--input)\b/.test(command)) {
  const m = /\brepos\/([\w.-]+\/[\w.-]+)\/(contents|git|releases)\b/i.exec(command)
  if (m?.[1].toLowerCase() === REPO) deny('파일은 git push로만 올립니다.')
}

// cd와 git -C를 순서대로 따라가 실제로 push하는 폴더를 찾습니다.
const clean = p => p.replace(/^["']|["']$/g, '').replace(/^(~|\$HOME|\$\{HOME\})(?=\/|$)/, homedir())
const PATH = `("[^"]+"|'[^']+'|[^\\s;&|)]+)`
let here = cwd
for (const part of command.split(/[;&|()\n]+/)) {
  const cd = new RegExp(`^\\s*cd\\s+${PATH}`).exec(part)
  if (cd) here = resolve(here, clean(cd[1]))
  if (!/\bgit\b.*\bpush\b/.test(part) || /\bgit\b.*\bstash\b/.test(part)) continue
  const c = new RegExp(`\\s-C\\s+${PATH}`).exec(part)
  check(c ? resolve(here, clean(c[1])) : here, part)
}

function check(dir, part) {
  const words = part.split(/\s+/).map(w => w.replace(/^["']|["']$/g, ''))
  const remotes = (git(dir, 'remote') ?? '').split('\n').filter(Boolean)
    .flatMap(n => (git(dir, 'remote', 'get-url', '--push', '--all', n) ?? '').split('\n'))
  if (![...remotes, ...words].some(isTarget) && !(git(dir, 'rev-parse', '--git-dir') === null && command.includes('aleccheon.github.io'))) return

  // 같은 명령에서 만든 커밋은 아직 없어서 검사할 수 없습니다.
  if (/\bgit\b[^\n;|&]*\s(commit|merge|cherry-pick|rebase|pull|am|revert|fetch|reset|checkout|switch|tag|branch)\b/.test(command)) {
    deny('검사할 수 있도록 커밋과 push를 서로 다른 명령으로 나눠 실행하세요.')
  }
  const refs = words.map(w => w.replace(/^\+/, '').split(':')[0]).filter(w => w && !w.startsWith('-'))
    .map(w => git(dir, 'rev-parse', '--verify', '--quiet', `${w}^{commit}`)?.trim()).filter(Boolean)
  const log = git(dir, '-c', 'core.quotePath=false', 'log', '-m', '--name-only', '--format=%x00%H', 'HEAD', '--branches', '--tags', ...refs, '--')
  if (log === null) deny('올릴 내용을 확인하지 못했습니다.')

  for (const entry of log.split('\0').filter(Boolean)) {
    const [commit, ...files] = entry.split('\n').filter(Boolean)
    const extra = files.filter(f => !ALLOWED.has(f))
    if (extra.length) deny(`커밋 ${commit.slice(0, 7)}에 허용하지 않은 파일이 있습니다: ${extra.slice(0, 5).join(', ')}${extra.length > 5 ? ` 외 ${extra.length - 5}개` : ''}`)
    const key = files.includes(KEY) ? git(dir, 'show', `${commit}:${KEY}`) : null
    if (key !== null && !PUBLIC_KEY.test(key)) deny(`커밋 ${commit.slice(0, 7)}의 ${KEY}가 공개 키 형식이 아닙니다.`)
    if (files.includes('.nojekyll') && git(dir, 'show', `${commit}:.nojekyll`)) deny('.nojekyll은 빈 파일이어야 합니다.')
  }
}
